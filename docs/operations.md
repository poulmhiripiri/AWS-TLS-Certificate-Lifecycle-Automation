# Operate the service

| Signal | Owner | First check |
| --- | --- | --- |
| Renewal action required or approaching expiry | Cloud Platform / NOC | Confirm ACM is eligible and the validation CNAME is still present in public DNS. Check delegation and CAA. |
| Configured ACM ARN differs | Cloud Platform | Compare CloudFormation outputs with CloudFront and check for a manual change or a stale monitor role. |
| Live fingerprint differs | Cloud Platform / SOC | Check ACM's current leaf and the CloudFront deployment status. Probe from another network before escalating persistent drift. |
| Public HTTPS fails or leaf expires within 72 hours | NOC / SOC | Test public DNS and HTTPS from outside AWS, identify the TLS termination point and check certificate health. |
| Pipeline failed | Platform / application owner | Review the failed CodeBuild phase and compare the public release marker with the intended commit. |
| Monday report | CISO / GRC / service owner | Review open findings and assign an owner and action date. |

The scheduled runner observes one network vantage point per run. GitHub Actions schedules can run late. ACM and pipeline EventBridge notifications give operations a separate alert path.

## Restore a content release

Revert the faulty Git commit and publish through the pipeline. The lab publishes a simple page and does not delete obsolete keys automatically. Remove retired objects through a controlled change. S3 versioning is available for recovery if a deployment partially succeeds. Multi-file uploads are not atomic. For a larger site, use immutable versioned assets and switch an entry point after every asset is uploaded and checked.

The lab disables CloudFront caching to keep release evidence easy to read. For production, use suitable cache policies and immutable assets, then plan how to invalidate or shorten caching of entry points and release metadata.

## Change a certificate profile

The stack uses RSA 2048 by default and supports ACM ECDSA profiles. Test an algorithm change on a separate lab hostname before updating the viewer certificate. Review the CloudFormation change set for certificate replacement, preserve an approved rollback certificate for production changes, and update the monitor stack and GitHub variables if the ARN changes. Verify the new certificate over HTTPS before closing the change.

Treat a real key compromise as an incident. Replace the certificate, verify the public termination points, and coordinate revocation with the issuing CA. Keep the ACM DNS validation CNAME for active certificates. Shorter validity limits the remaining lifetime of a certificate. Key reuse can extend the relevance of a compromised key.

## Check hybrid TLS

Run these probes with OpenSSL 3.5 or a build that supports the hybrid group. Each command offers one group and requires a verified TLS 1.3 handshake. Record the negotiated group, certificate signature and edge location where available.

```bash
scripts/probe-group tls-lab.example.com:443 tls-lab.example.com X25519
scripts/probe-group tls-lab.example.com:443 tls-lab.example.com X25519MLKEM768
```

The hybrid probe tests viewer-to-CloudFront key establishment. The ACM RSA or ECDSA key still signs the authentication handshake. Post-quantum certificate signatures are a separate migration from ML-KEM.

## Retire a sandbox

Remove the scheduled GitHub workflow or disable it, then delete the monitor stack followed by the delivery stack. The content and artifact buckets are retained to protect evidence. Review their contents and manually remove them when no longer needed. Review any ACM CNAME left in Route 53. Keep it if another active certificate relies on it.

## References

- [CA/Browser Forum TLS Baseline Requirements](https://cabforum.org/working-groups/server/baseline-requirements/documents/CA-Browser-Forum-TLS-BR-2.2.2-redlined.pdf)
- [ACM DNS renewal conditions](https://docs.aws.amazon.com/acm/latest/userguide/dns-renewal-validation.html)
- [CloudFront viewer key exchange groups](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html)
- [ACM events in EventBridge](https://docs.aws.amazon.com/eventbridge/latest/ref/events-ref-acm.html)
- [AWS CodeConnections source action](https://docs.aws.amazon.com/codepipeline/latest/userguide/action-reference-CodestarConnectionSource.html)
