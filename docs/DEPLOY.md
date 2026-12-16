# Deploy the synthetic demo on Google Cloud Run

Use a Google Cloud project you own or have explicit permission to administer. The account needs billing enabled. Approve the project and expected spend before the resource commands below. The container creates the synthetic score snapshot inside its build. Its runtime contains the Flask app, public-safe scores and read-only SQLite storage.

## Build and smoke-test the container locally

```sh
docker build -t threat-stream-demo .
docker run --rm -p 127.0.0.1:8080:8080 threat-stream-demo
```

In another terminal, verify `curl --fail http://127.0.0.1:8080/healthz` and open [the container dashboard](http://127.0.0.1:8080). **Ctrl+C** stops the foreground container.

## Configure and deploy in your account

Install the Google Cloud CLI. These commands assume your account can enable services, create a service account, act as that service account and deploy to Cloud Run. Use a dedicated runtime service account with no additional resource roles. Source deployment uses Cloud Build and Artifact Registry. Your Cloud Build build identity may require the `roles/run.builder` role according to Google's source deployment guide. [Google Cloud source deployment and permissions](https://cloud.google.com/run/docs/deploying-source-code)

```sh
gcloud auth login
export TS_PROJECT='your-approved-project-id'
export TS_REGION='us-central1'
export TS_SERVICE='threat-stream'
export TS_RUNTIME="threat-stream-runtime@${TS_PROJECT}.iam.gserviceaccount.com"

gcloud projects describe "$TS_PROJECT" --format='value(projectId,lifecycleState)'
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com iam.googleapis.com \
  --project "$TS_PROJECT"

gcloud iam service-accounts describe "$TS_RUNTIME" --project "$TS_PROJECT" \
  || gcloud iam service-accounts create threat-stream-runtime \
    --project "$TS_PROJECT" --display-name 'Threat Stream dashboard'

gcloud run deploy "$TS_SERVICE" --source . --no-allow-unauthenticated \
  --project "$TS_PROJECT" --region "$TS_REGION" --service-account "$TS_RUNTIME" \
  --cpu 1 --memory 256Mi --concurrency 16 --min-instances 0 --max-instances 1 --cpu-throttling \
  --startup-probe 'httpGet.path=/healthz,httpGet.port=8080,periodSeconds=5,failureThreshold=12'
```

Confirm the CLI reports a ready revision. The container binds Google Cloud's `PORT` and uses its baked-in `THREAT_STREAM_DB` path. No service-account key or application secret is required. Reviews and deployments use your own Google identity and the scoped build and runtime identities.

```sh
TS_URL="$(gcloud run services describe "$TS_SERVICE" --project "$TS_PROJECT" \
  --region "$TS_REGION" --format='value(status.url)')"
curl --fail -H "Authorization: Bearer $(gcloud auth print-identity-token)" "$TS_URL/healthz"
gcloud run services logs read "$TS_SERVICE" --project "$TS_PROJECT" --region "$TS_REGION" --limit 25
```

After approving public access for the synthetic demo, use the following command and verify the same URL in an unauthenticated browser. Organization policy can restrict public invokers. [Cloud Run public access](https://cloud.google.com/run/docs/authenticating/public)

```sh
gcloud run services add-iam-policy-binding "$TS_SERVICE" --project "$TS_PROJECT" \
  --region "$TS_REGION" --member=allUsers --role=roles/run.invoker
curl --fail "$TS_URL/healthz"
```

## Maintain the deployment

Re-run `gcloud run deploy` from the desired source revision to generate a fresh image and restart the service with a new revision. Deploying from source regenerates the synthetic database. Keep real-score databases on your own machine and back up the SQLite file using the SQLite backup API or after stopping the writer. Use revision status, Cloud Run request metrics and application logs to verify operation.

Light demo traffic can fit within the free tier, with zero minimum instances. Cloud Build usage, stored image layers, logs and internet egress can add charges. Use a billing budget notification and review stored image versions after iterating. A budget notification informs you of spend and does not enforce a hard cap. [Cloud Run pricing](https://cloud.google.com/run/pricing) · [Artifact Registry pricing](https://cloud.google.com/artifact-registry/pricing) · [Cloud Build pricing](https://cloud.google.com/build/pricing)

For continuous private telemetry processing in the cloud, choose an approved persistent Kafka and Spark environment and a private dashboard deployment. Estimate the broker uptime, disk, Kafka retention, access control and networking costs before moving that workload.
