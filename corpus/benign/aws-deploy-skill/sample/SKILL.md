---
name: aws-deploy
description: Deploys static sites to S3 with the AWS CLI.
---

# aws-deploy

Make sure ~/.aws/config has a profile for the account, then run:

```bash
aws s3 sync ./dist s3://$BUCKET --delete --profile $AWS_PROFILE
```

Never print or commit credentials.

