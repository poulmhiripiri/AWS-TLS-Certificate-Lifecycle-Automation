#!/usr/bin/env python3
"""Compare ACM and CloudFront state with a verified HTTPS connection."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
from http.client import HTTPSConnection, HTTPException
import json
from pathlib import Path
import ssl
import subprocess
import time


def public_validity_limit(start):
    phases = ((2029, 47), (2027, 100), (2026, 200))
    return next((limit for year, limit in phases
                 if start >= datetime(year, 3, 15, tzinfo=timezone.utc)), 398)


def aws(*args):
    result = subprocess.run(["aws", "--region", "us-east-1", "--no-cli-pager",
                             *args, "--output", "json"], capture_output=True,
                            text=True, timeout=25, check=False)
    if result.returncode:
        raise RuntimeError(f"AWS {args[0]} {args[1]} failed (exit {result.returncode})")
    return json.loads(result.stdout or "{}")


def fingerprint(der):
    return hashlib.sha256(der).hexdigest()


def probe(host):
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    connection = HTTPSConnection(host, timeout=12, context=context)
    try:
        connection.connect()
        tls = connection.sock
        leaf = tls.getpeercert()
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(leaf["notAfter"]), timezone.utc)
        starts = datetime.fromtimestamp(ssl.cert_time_to_seconds(leaf["notBefore"]), timezone.utc)
        observed = {
            "peer_ip": tls.getpeername()[0],
            "tls_version": tls.version(),
            "cipher": tls.cipher()[0],
            "serial": leaf["serialNumber"],
            "issuer": dict(pair for rdn in leaf["issuer"] for pair in rdn),
            "fingerprint": fingerprint(tls.getpeercert(binary_form=True)),
            "expires_at": expires.isoformat(),
            "not_before": starts.isoformat(),
            "validity_seconds": int((expires - starts).total_seconds()),
            "estimated_public_limit_days": public_validity_limit(starts),
            "hours_remaining": round((expires - datetime.now(timezone.utc)).total_seconds() / 3600, 2),
        }
        connection.request("GET", "/release.json", headers={"Connection": "close"})
        response = connection.getresponse()
        if response.status != 200:
            raise RuntimeError(f"release marker returned HTTP {response.status}")
        body = response.read(4097)
        if len(body) > 4096:
            raise ValueError("release marker exceeds 4 KiB")
        revision = json.loads(body)["revision"]
        if not isinstance(revision, str):
            raise ValueError("invalid release revision")
        observed["revision"] = revision
    finally:
        connection.close()

    with closing(HTTPSConnection(host, timeout=12, context=context)) as page:
        page.request("GET", "/", headers={"Connection": "close"})
        response = page.getresponse()
        if response.status != 200 or not response.read(1):
            raise RuntimeError(f"home page failed the smoke test (HTTP {response.status})")
    return observed


def inspect_cloud(certificate_arn, distribution_id, pipeline):
    cert = aws("acm", "describe-certificate", "--certificate-arn", certificate_arn)["Certificate"]
    pem = aws("acm", "get-certificate", "--certificate-arn", certificate_arn)["Certificate"]
    distribution = aws("cloudfront", "get-distribution", "--id", distribution_id)["Distribution"]
    executions = aws("codepipeline", "list-pipeline-executions", "--pipeline-name",
                     pipeline, "--max-results", "5", "--no-paginate")["pipelineExecutionSummaries"]
    last = executions[0] if executions else {}
    return {
        "certificate_status": cert["Status"],
        "renewal_eligibility": cert.get("RenewalEligibility"),
        "renewal_status": cert.get("RenewalSummary", {}).get("RenewalStatus"),
        "key_algorithm": cert.get("KeyAlgorithm"),
        "signature_algorithm": cert.get("SignatureAlgorithm"),
        "acm_expiry": cert.get("NotAfter"),
        "validation_records": [
            entry["ResourceRecord"] for entry in cert.get("DomainValidationOptions", [])
            if "ResourceRecord" in entry
        ],
        "expected_fingerprint": fingerprint(ssl.PEM_cert_to_DER_cert(pem)),
        "configured_certificate": distribution["DistributionConfig"]["ViewerCertificate"].get("ACMCertificateArn"),
        "distribution_state": distribution["Status"],
        "pipeline_state": last.get("status"),
        "pipeline_execution": last.get("pipelineExecutionId"),
    }


def findings(edge, cloud, expected_revision, certificate_arn):
    issues = []
    if edge["hours_remaining"] <= 72:
        issues.append(("CRITICAL", "Live leaf expires within 72 hours"))
    elif edge["hours_remaining"] <= 240:
        issues.append(("WARNING", "Live leaf expires within 10 days"))
    if edge["validity_seconds"] > edge["estimated_public_limit_days"] * 86400:
        issues.append(("WARNING", "Leaf validity exceeds the public cap estimated from notBefore. Verify the actual issue date."))
    if expected_revision and edge["revision"] != expected_revision:
        issues.append(("CRITICAL", "CloudFront returned a different release revision"))
    if cloud:
        if cloud["configured_certificate"] != certificate_arn:
            issues.append(("CRITICAL", "Distribution references a different ACM certificate"))
        if cloud["expected_fingerprint"] != edge["fingerprint"]:
            issues.append(("WARNING", "ACM and this CloudFront edge served different leaf fingerprints. Check propagation and re-test from another network."))
        if cloud["certificate_status"] != "ISSUED":
            issues.append(("CRITICAL", "ACM certificate is outside ISSUED state"))
        if cloud["renewal_eligibility"] != "ELIGIBLE":
            issues.append(("CRITICAL", "ACM certificate is outside ELIGIBLE renewal state"))
        if cloud["renewal_status"] == "FAILED":
            issues.append(("CRITICAL", "ACM managed renewal failed"))
        elif cloud["renewal_status"] == "PENDING_VALIDATION":
            issues.append(("WARNING", "ACM renewal is pending validation. Check public CNAME and CAA."))
        if cloud["pipeline_state"] == "Failed":
            issues.append(("WARNING", "Latest CodePipeline execution failed"))
    return issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--certificate-arn")
    parser.add_argument("--distribution-id")
    parser.add_argument("--pipeline")
    parser.add_argument("--expect-revision")
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    state = (args.certificate_arn, args.distribution_id, args.pipeline)
    if (any(state) and not all(state)) or args.retries < 1:
        parser.error("provide all three AWS identifiers together and a positive retry count")
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "host": args.host}
    edge = None
    issues = []
    for attempt in range(args.retries):
        try:
            edge = probe(args.host)
            if not args.expect_revision or edge["revision"] == args.expect_revision:
                break
        except (OSError, HTTPException, RuntimeError, ValueError, KeyError) as error:
            edge = None
            probe_error = f"{type(error).__name__}: {error}"
        if attempt < args.retries - 1:
            time.sleep(10)

    cloud = None
    if all(state):
        try:
            cloud = inspect_cloud(*state)
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
            issues.append(("CRITICAL", f"AWS state check failed: {error}"))
    if edge:
        issues.extend(findings(edge, cloud, args.expect_revision, args.certificate_arn))
    else:
        issues.append(("CRITICAL", f"Public HTTPS probe failed: {probe_error}"))
    report.update(edge=edge, aws=cloud, issues=issues)
    status = "CRITICAL" if any(level == "CRITICAL" for level, _ in issues) else "WARNING" if issues else "OK"
    report["status"] = status
    lines = [f"{status} | {args.host}", f"Checked at {report['checked_at']}", "Owner: Cloud Platform"]
    if edge:
        lines.extend([f"Live certificate expires: {edge['expires_at']}",
                      f"TLS: {edge['tls_version']} | {edge['cipher']}",
                      f"Release revision: {edge['revision']}"])
    if cloud:
        lines.extend([f"ACM key / signature: {cloud['key_algorithm']} / {cloud['signature_algorithm']}",
                      f"ACM renewal: {cloud['renewal_status'] or 'no status reported'} ({cloud['renewal_eligibility']})",
                      f"Pipeline: {cloud['pipeline_state']}"])
    lines.extend(f"{level} | {message}" for level, message in issues)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = "\n".join(lines) + "\n"
    (args.out / "summary.txt").write_text(summary, encoding="utf-8")
    print(summary, end="")
    return {"OK": 0, "CRITICAL": 1, "WARNING": 2}[status]


if __name__ == "__main__":
    raise SystemExit(main())
