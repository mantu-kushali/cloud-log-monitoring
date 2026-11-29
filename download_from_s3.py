import boto3

BUCKET = "mantu-log-monitoring-2026-176246208861-ap-southeast-2-an"

s3 = boto3.client("s3")
objects = s3.list_objects_v2(Bucket=BUCKET, Prefix="logs/").get("Contents", [])
if not objects:
    print("No logs found in S3")
else:
    latest = max(objects, key=lambda o: o["LastModified"])
    s3.download_file(BUCKET, latest["Key"], "logs/access.log")
    print("Downloaded", latest["Key"], "to logs/access.log")
