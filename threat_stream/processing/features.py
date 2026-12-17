"""Spark SQL aggregations for 60-second UCES feature reports."""
from pyspark.sql import functions as F

from threat_stream.ingestion.records import UCES_FIELDS
from threat_stream.scoring import model as U

SCHEMA = ", ".join(
    f"{column} {'INT' if column in ('src_port', 'dst_port', 'severity') else 'BIGINT' if column.startswith(('bytes', 'packets')) else 'STRING'}"
    for column in UCES_FIELDS
)


def parse(df):
    """Rows with a `value` column of UCES JSON -> typed UCES rows."""
    events = df.select(F.from_json(F.col("value").cast("string"), SCHEMA).alias("e")).select("e.*")
    identity = F.to_json(F.struct(*(F.col(name) for name in UCES_FIELDS if name not in {"event_id", "ingest_time"})))
    return (events.withColumn("event_time", F.try_to_timestamp("event_time"))
            .where(F.col("event_time").isNotNull())
            .withColumn("event_id", F.when(F.length("event_id") > 0, F.col("event_id")).otherwise(F.sha2(identity, 256))))


def is_internal(ip):
    # Common internal, reserved, link-local and carrier-grade NAT ranges.
    v4 = ip.rlike(r"^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\."
                  r"|192\.0\.[02]\.|198\.1[89]\.|198\.51\.100\.|203\.0\.113\.|24\d\.|25[0-5]\.)")
    v6 = ip.rlike(r"^(f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|0:0:0:0:0:0:0:[01]$|0:0:0:0:0:ffff:|2001:db8:)")  # uces.py canonical form
    return v4 | v6


def basename(c):
    return F.lower(F.regexp_extract(F.translate(F.coalesce(c, F.lit("")), "/", "\\"), r"([^\\]*)$", 1))


def entropy(c):
    """Shannon entropy (bits per character) of a string, as JVM higher-order functions."""
    chars, n = F.split(c, ""), F.length(c)
    p = lambda ch: F.size(F.filter(chars, lambda x: x == ch)) / n  # noqa: E731
    return F.when(n == 0, F.lit(0.0)).otherwise(-F.aggregate(F.array_distinct(chars), F.lit(0.0), lambda acc, ch: acc + p(ch) * F.log2(p(ch))))


def count_if(cond):
    return F.sum(F.when(cond, 1).otherwise(0))


def distinct(c):
    return F.size(F.collect_set(c))  # exact distinct count; countDistinct is not allowed in streaming aggregations


def windowed(df, key, entity_type, aggs, names):
    return (df.groupBy(F.window("event_time", "60 seconds").alias("w"), F.col(key).alias("entity")).agg(*aggs)
              .select("entity", F.lit(entity_type).alias("entity_type"),
                      F.date_format("w.start", "yyyy-MM-dd'T'HH:mm:ss'Z'").alias("window_start"),
                      *[F.col(c).cast("double").alias(c) for c in names]))


def network_features(e, common_ports):
    n = e.where((F.col("source") == "network") & F.col("src_ip").isNotNull())
    t, dst = F.col("event_type"), F.col("dst_ip")
    aggs = [F.count(F.lit(1)).alias("n_events"),
            count_if(t.isin("flow", "device_flow")).alias("n_flow"),
            *[count_if(t == k).alias(f"n_{k}") for k in ("dns", "tls", "http", "quic", "anomaly")],
            distinct(dst).alias("distinct_dst_ip"), distinct("dst_port").alias("distinct_dst_port"),
            distinct("domain").alias("distinct_domains"), distinct(F.when(is_internal(dst), dst)).alias("distinct_internal_dst"),
            count_if(F.col("dst_port").isNotNull() & ~F.col("dst_port").isin(*common_ports)).alias("uncommon_port_events"),
            *[F.coalesce(F.sum(c), F.lit(0)).alias(c) for c in ("bytes_out", "bytes_in", "packets_out", "packets_in")]]
    observed = t == "device_flow"
    standard = windowed(n.where(~observed), "src_ip", "ip", aggs, U.NET_BASE)
    devices = windowed(n.where(observed & F.col("host").isNotNull()), "host", "host", aggs, U.NET_BASE)
    return standard.unionByName(devices)


def endpoint_features(e):
    d = e.where((F.col("source") == "endpoint") & F.col("host").isNotNull())
    start = F.col("event_type") == "process_start"
    proc, parent = basename(F.col("process")), basename(F.col("parent_process"))
    cmd = F.coalesce(F.col("command_line"), F.lit(""))
    shell = start & proc.isin(*U.SHELLS)
    aggs = [count_if(start).alias("n_start"), count_if(F.col("event_type") == "process_end").alias("n_end"),
            distinct(F.when(start, proc)).alias("distinct_process"), distinct(F.when(start, parent)).alias("distinct_parent"),
            distinct("user").alias("distinct_user"),
            count_if(F.lower(F.col("outcome")).isin("failure", "failed", "fail")).alias("n_failed"),
            count_if(shell).alias("n_shell"), count_if(shell & parent.isin(*U.OFFICE_PARENTS)).alias("n_office_shell"),
            count_if(start & cmd.rlike(U._ENC_RE.pattern)).alias("n_enc_cmd"),
            F.max(F.when(start, F.length(cmd)).otherwise(0)).alias("cmd_len_max"),
            F.max(F.when(start, entropy(cmd)).otherwise(0.0)).alias("cmd_entropy_max")]
    return windowed(d, "host", "host", aggs, U.EP_BASE)
