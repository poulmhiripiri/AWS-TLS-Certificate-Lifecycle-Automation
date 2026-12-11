# AWS TLS Certificate Lifecycle

**Poul Mhiripiri · Cloud security and infrastructure portfolio**

I wanted to extend my private S3 and CloudFront deployment into a project that answers an operational question. If ACM renews a certificate, how do I prove that users are receiving the renewed certificate at the edge?

This builds on my S3, Origin Access Control, Route 53 and CodePipeline work. It also borrows the pull-request validation approach from my Multi-AZ Terraform and GitHub Actions project. I used CloudFormation here so the AWS resources can be installed from the CLI without setting up a Terraform backend for the lab.

```mermaid
flowchart TD
    DNS["Route 53 public DNS"] --> Edge["CloudFront TLS"]
    ACM["ACM in us-east-1"] --> Edge
    DNS -->|"Validation CNAME"| ACM
    Edge -->|"Signed OAC request"| S3["Private S3 origin"]
    Git["GitHub main"] --> Pipeline["CodePipeline and CodeBuild"]
    Pipeline -->|"Publish site and revision"| S3
    Actions["GitHub Actions monitor"] -->|"Live HTTPS probe"| Edge
    Actions -->|"Read renewal state and leaf"| ACM
    Actions --> SNS["SNS stakeholder reports"]
    ACM -->|"Renewal events via EventBridge"| SNS
```

## How it works

| Job | What the project does |
| --- | --- |
| Issue and renew | CloudFormation requests an ACM public certificate in Northern Virginia. Route 53 provides DNS validation. ACM manages renewal while the certificate is eligible and its validation record remains public. |
| Install at the edge | CloudFormation attaches the ACM ARN to CloudFront. During managed renewal the ARN stays in place, and CloudFront deploys the renewed certificate. S3 holds only site content. |
| Deliver the site | CodePipeline watches GitHub `main` through CodeConnections. CodeBuild tests the repository, uploads the site and publishes a revision marker. It checks the live hostname and the marker before the pipeline succeeds. |
| Check what users see | GitHub Actions assumes a scoped AWS role through OIDC. It checks the reachable HTTPS endpoint, compares the served leaf SHA-256 fingerprint with ACM, verifies the distribution's configured ARN and records expiry, renewal state and the latest pipeline execution. |
| Notify owners | EventBridge routes ACM renewal risks and pipeline failures to the operations SNS topic. The external check sends findings to operations and a Monday review to the governance topic. |

An ACM fingerprint may briefly differ from the leaf seen at a CloudFront edge during propagation. The report flags that for investigation. An unexpected configured ARN, an untrusted HTTPS connection or a failed managed renewal makes the check critical. The public validity cap check estimates the issuance date from the certificate's `notBefore` value. Verify the actual issue date if a warning falls close to a CA/Browser Forum cutover.

## Run it

- [Deploy the lab](docs/deploy.md) covers the Route 53 prerequisites, CodeConnections, CloudFormation, GitHub OIDC and acceptance checks.
- [Operate the service](docs/operations.md) covers alerts, certificate drift, rollback and a hybrid post-quantum TLS test.
- [Capture evidence](docs/evidence.md) gives me a place to record the first AWS deployment and explain it in an interview.

```bash
python3 -m unittest discover -s tests -v
cfn-lint -r us-east-1 -t infra/edge.yaml infra/monitor-role.yaml
```

The tests exercise a real loopback TLS connection and check release mismatch, renewal failure, expiry thresholds and validity cutovers. AWS deployment evidence is collected separately after the stack is installed.
