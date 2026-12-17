"""Spark expressions for converting endpoint, network and honeypot events to UCES."""
import os
import sys
from functools import reduce

import pyspark
from pyspark.sql import SparkSession
from pyspark.sql import functions as F

from threat_stream.ingestion.records import TOPICS, UCES_FIELDS

# Only the fields UCES needs; everything else stays available in `raw`.
ENDPOINT_JSON = """`@timestamp` STRING, host STRUCT<name: STRING>, event STRUCT<outcome: STRING>,
    winlog STRUCT<record_id: STRING, computer_name: STRING, event_id: STRING, event_data: MAP<STRING, STRING>>,
    macos STRUCT<host: STRING, timestamp: STRING, process: STRING, category: STRING, record_id: STRING>"""
DEVICE_SOCKET = ("STRUCT<timestamp: STRING, host: STRING, process: STRING, protocol: STRING, src_ip: STRING, "
                 "src_port: INT, dst_ip: STRING, dst_port: INT, bytes_out: BIGINT, bytes_in: BIGINT>")
NETWORK_JSON = f"""timestamp STRING, event_type STRING, flow_id STRING, tx_id STRING, host STRUCT<name: STRING>,
    log STRUCT<offset: STRING, file: STRUCT<fingerprint: STRING>>,
    src_ip STRING, src_port INT, dest_ip STRING, dest_port INT, proto STRING, app_proto STRING,
    flow STRUCT<bytes_toserver: BIGINT, bytes_toclient: BIGINT, pkts_toserver: BIGINT, pkts_toclient: BIGINT>,
    dns STRUCT<queries: ARRAY<STRUCT<rrname: STRING>>>, tls STRUCT<sni: STRING>, http STRUCT<hostname: STRING>,
    alert STRUCT<signature: STRING, severity: INT>, anomaly STRUCT<event: STRING>,
    macos_network {DEVICE_SOCKET}, device_network {DEVICE_SOCKET}"""
HONEYPOT_JSON = """timestamp STRING, eventid STRING, session STRING, sensor STRING, message STRING,
    src_ip STRING, src_port INT, dst_ip STRING, dst_port INT, protocol STRING, username STRING, input STRING"""


def endpoint(j):
    w, d, mac = j["winlog"], j["winlog"]["event_data"], j["macos"]
    windows_type = (F.when(w["event_id"] == "4688", "process_start")
                    .when(w["event_id"] == "4689", "process_end")
                    .otherwise(F.concat(F.lit("windows_"), w["event_id"])))
    return [
        F.when(mac.isNotNull(), F.concat_ws("|", F.lit("macos"), mac["host"], mac["timestamp"],
                                           mac["process"], mac["category"], mac["record_id"]))
         .otherwise(F.concat_ws("|", w["computer_name"], w["record_id"])).alias("key"),
        F.try_to_timestamp(F.coalesce(mac["timestamp"], j["@timestamp"])).alias("event_time"),
        F.coalesce(mac["host"], w["computer_name"], j["host"]["name"]).alias("host"),
        F.when(mac["category"].isin("gatekeeper_block", "malware_detected", "authentication_failed"),
               F.concat(F.lit("macos_"), mac["category"])).otherwise(windows_type).alias("event_type"),
        F.when(mac["category"] == "authentication_failed", "failure").otherwise(j["event"]["outcome"]).alias("outcome"),
        F.nullif(d["SubjectUserName"], F.lit("-")).alias("user"),
        F.coalesce(mac["process"], d["NewProcessName"], d["ProcessName"]).alias("process"),
        d["ParentProcessName"].alias("parent_process"),
        d["CommandLine"].alias("command_line"),
    ]


def network(j):  # Suricata EVE or metadata from an enrolled device.
    device = F.coalesce(j["device_network"], j["macos_network"])
    observed = device["host"].isNotNull() & (F.length(device["host"]) > 0)
    return [
        # Filebeat's fingerprint and offset distinguish separate lines in one flow.
        F.when(observed, F.concat_ws("|", F.when(j["device_network"].isNotNull(), "device_network").otherwise("macos_network"),
                                     device["host"], device["timestamp"],
                                     device["process"], device["protocol"], device["src_ip"], device["src_port"],
                                     device["dst_ip"], device["dst_port"]))
         .otherwise(F.concat_ws("|", j["host"]["name"], j["log"]["file"]["fingerprint"], j["log"]["offset"],
                                j["flow_id"], j["event_type"], j["tx_id"], j["timestamp"])).alias("key"),
        F.try_to_timestamp(F.coalesce(device["timestamp"], j["timestamp"])).alias("event_time"),
        F.coalesce(device["host"], j["host"]["name"]).alias("host"),
        F.when(observed, "device_flow").when(j["event_type"] != "stats", j["event_type"]).alias("event_type"),
        F.coalesce(device["src_ip"], j["src_ip"]).alias("src_ip"),
        F.coalesce(device["src_port"], j["src_port"]).alias("src_port"),
        F.coalesce(device["dst_ip"], j["dest_ip"]).alias("dst_ip"),
        F.coalesce(device["dst_port"], j["dest_port"]).alias("dst_port"),
        F.lower(F.coalesce(device["protocol"], F.nullif(j["app_proto"], F.lit("failed")), j["proto"])).alias("protocol"),
        device["process"].alias("process"),
        F.coalesce(F.try_element_at(j["dns"]["queries"], F.lit(1))["rrname"], j["tls"]["sni"], j["http"]["hostname"]).alias("domain"),
        F.coalesce(j["alert"]["signature"], j["anomaly"]["event"]).alias("signature"),
        j["alert"]["severity"].alias("severity"),
        F.coalesce(device["bytes_out"], j["flow"]["bytes_toserver"]).alias("bytes_out"),
        F.coalesce(device["bytes_in"], j["flow"]["bytes_toclient"]).alias("bytes_in"),
        j["flow"]["pkts_toserver"].alias("packets_out"), j["flow"]["pkts_toclient"].alias("packets_in"),
    ]


def honeypot(j):  # Cowrie cowrie.json
    e = j["eventid"]
    return [
        F.concat_ws("|", j["sensor"], j["session"], e, j["timestamp"], j["message"]).alias("key"),
        F.try_to_timestamp(j["timestamp"]).alias("event_time"),
        j["sensor"].alias("host"),
        F.when(e.startswith("cowrie.login."), "login")  # cowrie.session.connect -> session_connect
         .otherwise(F.regexp_replace(F.regexp_replace(e, r"^cowrie\.", ""), r"\.", "_")).alias("event_type"),
        F.when(e == "cowrie.login.success", "success").when(e == "cowrie.login.failed", "failure").alias("outcome"),
        j["src_ip"].alias("src_ip"), j["src_port"].alias("src_port"),
        j["dst_ip"].alias("dst_ip"), j["dst_port"].alias("dst_port"),
        j["protocol"].alias("protocol"),
        j["username"].alias("user"),
        j["input"].alias("command_line"),
    ]


SOURCES = {
    TOPICS["endpoint"]: ("endpoint", ENDPOINT_JSON, endpoint),
    TOPICS["network"]: ("network", NETWORK_JSON, network),
    TOPICS["honeypot"]: ("honeypot", HONEYPOT_JSON, honeypot),
}


def canonical_ip(c):
    """IPv4 as-is; IPv6 as 8 lowercase groups without leading zeros or '::', so Suricata's
    '2603:1061:13f0:010a:0000:0000:...' and another tool's '2603:1061:13f0:10a::...' match. Junk -> null."""
    ip = F.lower(F.trim(c))
    present = F.size(F.filter(F.split(ip, ":"), lambda g: g != ""))
    expanded = F.when(ip.contains("::"), F.replace(ip, F.lit("::"), F.concat(F.lit(":"), F.repeat(F.lit("0:"), 8 - present))))
    ip6 = F.regexp_replace(F.regexp_replace(F.coalesce(expanded, ip), "^:|:$", ""), "(^|:)0+([0-9a-f])", "$1$2")
    ipv4 = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    return (F.when(ip.rlike(rf"^{ipv4}(\.{ipv4}){{3}}$"), ip)
             .when(ip6.rlike("^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$"), ip6))


def normalise(kafka):
    """Input rows (topic, value, timestamp) -> UCES rows. Unparseable events are dropped."""
    df = kafka.select("topic", F.col("value").cast("string").alias("raw"), F.col("timestamp").alias("ingest_time"))
    parts = [df.where(F.col("topic") == topic)
               .select("raw", "ingest_time", F.from_json("raw", schema).alias("j"))
               .select("raw", "ingest_time", F.lit(name).alias("source"), *mapping(F.col("j")))
             for topic, (name, schema, mapping) in SOURCES.items()]
    return (reduce(lambda a, b: a.unionByName(b, allowMissingColumns=True), parts)
            .where(F.col("event_time").isNotNull() & F.col("event_type").isNotNull())
            .withColumn("event_id", F.sha2(F.concat_ws("|", "source", F.when(F.length("key") > 0, F.col("key")).otherwise(F.col("raw"))), 256))
            .withColumn("src_ip", canonical_ip("src_ip"))
            .withColumn("dst_ip", canonical_ip("dst_ip"))
            .select(*UCES_FIELDS))


def session(kafka: bool = False):
    master = os.getenv("SPARK_MASTER", "local[2]")
    builder = (SparkSession.builder.master(master).appName("threat-stream")
               .config("spark.sql.session.timeZone", "UTC")
               .config("spark.sql.shuffle.partitions", "4")
               .config("spark.ui.enabled", "false"))
    if master.startswith("local"):
        os.environ.setdefault("PYSPARK_PYTHON", sys.executable)
        builder = builder.config("spark.driver.host", "127.0.0.1").config("spark.driver.bindAddress", "127.0.0.1")
    if kafka:
        jars = os.getenv("SPARK_KAFKA_JARS")
        if jars:
            builder = builder.config("spark.jars", jars)
        else:
            connector = f"org.apache.spark:spark-sql-kafka-0-10_2.13:{pyspark.__version__}"
            builder = builder.config("spark.jars.packages", connector)
    spark = builder.getOrCreate()
    spark.sparkContext.setLogLevel("WARN")
    return spark


def as_json(events):
    fields = [F.col(name) for name in UCES_FIELDS]
    return events.select(F.to_json(F.struct(*fields), {"timestampFormat": "yyyy-MM-dd'T'HH:mm:ss.SSSSSSXXX"}).alias("value"))
