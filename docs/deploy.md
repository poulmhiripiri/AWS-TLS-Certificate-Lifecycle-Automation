# Deploy the lab

Use an AWS sandbox account, a public Route 53 hosted zone delegated to that account, and a fresh hostname such as `tls-lab.example.com`. Pick a hostname that has no conflicting Route 53 record or CloudFront alias. The whole lab uses `us-east-1` to keep the pipeline, alerts and CloudFront viewer certificate together. Check the pricing for the resources before leaving a stack running.

## 1. Connect the repository

Push the project to your GitHub repository's `main` branch. In AWS CodeConnections, create a GitHub connection in `us-east-1`, authorise its GitHub App for this repository, and confirm the connection shows `Available`. Use a protected `main` branch with review and the GitHub CI check required before merging. The CodeBuild publish role runs code from this branch, so review changes to `buildspec.yml` and deployment scripts as carefully as infrastructure changes.

## 2. Create the delivery stack

Set the variables to match your AWS and GitHub configuration. Use an operations distribution list and a governance distribution list if you have them.

```bash
export AWS_REGION=us-east-1
STACK=aws-tls-lab
REPO=YOUR_GITHUB_OWNER/aws-tls-certificate-lifecycle
TLS_HOST=tls-lab.example.com
ZONE_ID=YOUR_PUBLIC_HOSTED_ZONE_ID
CONNECTION_ARN=YOUR_AVAILABLE_CONNECTION_ARN
OPS_EMAIL=cloud-operations@example.com
GRC_EMAIL=security-governance@example.com

aws cloudformation deploy --region "$AWS_REGION" \
  --template-file infra/edge.yaml --stack-name "$STACK" \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides Hostname="$TLS_HOST" HostedZoneId="$ZONE_ID" \
    Repository="$REPO" ConnectionArn="$CONNECTION_ARN" \
    OperationsEmail="$OPS_EMAIL" GovernanceEmail="$GRC_EMAIL"

aws cloudformation describe-stacks --region "$AWS_REGION" --stack-name "$STACK" \
  --query 'Stacks[0].Outputs[].[OutputKey,OutputValue]' --output table
```

Confirm both SNS subscription emails. CloudFormation creates the ACM validation CNAME in the same-account hosted zone. If issuance stalls, check public delegation, the CNAME and any CAA restrictions. Check CloudFormation and CodeBuild logs if the first pipeline run fails. After public DNS resolves, start the pipeline manually if the initial run did not succeed.

```bash
aws codepipeline start-pipeline-execution --region "$AWS_REGION" --name "$STACK"
curl --fail --show-error "https://$TLS_HOST/"
curl --fail --show-error "https://$TLS_HOST/release.json"
```

## 3. Enable GitHub monitoring

Create or reuse the IAM OIDC provider for `https://token.actions.githubusercontent.com` in the same AWS account and set its audience to `sts.amazonaws.com`. Use the ARN for that provider. Copy the other variables from the delivery stack outputs.

```bash
OIDC_ARN=YOUR_GITHUB_OIDC_PROVIDER_ARN
CERT_ARN=YOUR_CERTIFICATE_ARN
DIST_ID=YOUR_DISTRIBUTION_ID
ALERT_TOPIC=YOUR_ALERT_TOPIC_ARN
REVIEW_TOPIC=YOUR_REVIEW_TOPIC_ARN

aws cloudformation deploy --region "$AWS_REGION" \
  --template-file infra/monitor-role.yaml --stack-name "${STACK}-monitor" \
  --capabilities CAPABILITY_IAM \
  --parameter-overrides OidcProviderArn="$OIDC_ARN" Repository="$REPO" \
    CertificateArn="$CERT_ARN" DistributionId="$DIST_ID" PipelineName="$STACK" \
    AlertTopicArn="$ALERT_TOPIC" ReviewTopicArn="$REVIEW_TOPIC"
```

In GitHub **Settings → Secrets and variables → Actions → Variables**, set the following repository variables. The role trust policy restricts federation to this repository's `main` branch. No AWS access keys are needed in GitHub.

| Variable | Value |
| --- | --- |
| `TLS_HOSTNAME` | Public hostname without scheme |
| `TLS_CERTIFICATE_ARN` | `CertificateArn` |
| `TLS_DISTRIBUTION_ID` | `DistributionId` |
| `TLS_PIPELINE_NAME` | `PipelineName` |
| `TLS_ALERT_TOPIC_ARN` | `AlertTopicArn` |
| `TLS_REVIEW_TOPIC_ARN` | `ReviewTopicArn` |
| `TLS_MONITOR_ROLE_ARN` | `MonitorRoleArn` from the monitor stack |

Manually run **Check live TLS and ACM renewal** on `main` and select **Send the governance snapshot** once to verify delivery. The cron expressions use UTC. Check workflow notifications as well so failures before SNS publishing, such as an OIDC configuration error, reach the repository owners.

## 4. Verify the boundary

1. Open the HTTPS hostname and check `/release.json` against the deployed Git revision.
2. Visit the hostname over HTTP and confirm the HTTPS redirect.
3. Request an existing object at the regional S3 REST endpoint via an unauthenticated client. For example, `curl -i "https://SITE_BUCKET.s3.us-east-1.amazonaws.com/index.html"`. An anonymous request should return HTTP 403. The same object should load through CloudFront OAC.
4. Review CodePipeline run history, public DNS records, ACM managed renewal eligibility, the GitHub Actions report and both confirmed SNS subscriptions.
