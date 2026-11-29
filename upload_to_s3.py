import boto3
from datetime import datetime

BUCKET = "mantu-log-monitoring-2026-176246208861-ap-southeast-2-an"
LOCAL_FILE = "logs/access.log"

s3 = boto3.client("s3")
stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
key = f"logs/access_{stamp}.log"

s3.upload_file(LOCAL_FILE, BUCKET, key)
print(f"Uploaded {LOCAL_FILE} to s3://{BUCKET}/{key}")
