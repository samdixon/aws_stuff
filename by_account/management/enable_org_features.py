#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["boto3"]
# ///
"""Set up the AWS Organizations prerequisites for this directory's stacks.

Run from the organization management account (or a delegated administrator for
Organizations and IAM). Every step checks current state first, so the script is
idempotent and safe to re-run — the one exception is --delete-credentials,
which is opt-in and confirmed interactively.

Steps:
  1. Switch the organization to the ALL feature set. This opens a handshake
     that every *invited* member account must accept; accounts created through
     Organizations are approved automatically.
  2. Enable the SERVICE_CONTROL_POLICY and S3_POLICY policy types on the
     organization root, required by scp-org-guardrails.yaml and
     s3-public-access.yaml.
  3. Enable trusted access in Organizations for iam.amazonaws.com (centralized
     root access management), cloudtrail.amazonaws.com (org-trail.yaml),
     access-analyzer.amazonaws.com (access-analyzer.yaml) and
     account.amazonaws.com (member account contacts, step 5).
  4. Enable the RootCredentialsManagement and RootSessions IAM features
     (centralized root access management).
  5. With --security-contact-email, set the SECURITY alternate contact on every
     active account. Name and phone come from the management account's primary
     contact.
  6. Audit every active member account for long-term root credentials, and
     with --delete-credentials, remove them via STS AssumeRoot.

Steps 1-6 stop early if an earlier step leaves the organization in a pending
state; re-run once it settles.

Usage:
  ./enable_org_features.py --profile my-mgmt --dry-run
  ./enable_org_features.py --profile my-mgmt
  ./enable_org_features.py --profile my-mgmt --delete-credentials
"""

from __future__ import annotations

import argparse
import sys
import time

import boto3
from botocore.exceptions import ClientError

POLICY_TYPES = ("SERVICE_CONTROL_POLICY", "S3_POLICY")
POLL_SECONDS = 10
TRUSTED_SERVICE_PRINCIPALS = (
    "iam.amazonaws.com",
    "cloudtrail.amazonaws.com",
    "access-analyzer.amazonaws.com",
    "account.amazonaws.com",
)
REQUIRED_FEATURES = ("RootCredentialsManagement", "RootSessions")
AUDIT_POLICY = "arn:aws:iam::aws:policy/root-task/IAMAuditRootUserCredentials"
DELETE_POLICY = "arn:aws:iam::aws:policy/root-task/IAMDeleteRootUserCredentials"


class Skip(Exception):
    """A prerequisite is not met yet, so later steps cannot run."""


def log(message: str = "") -> None:
    print(message, flush=True)


# --- step 1: all features ---------------------------------------------------


def describe_org(orgs):
    try:
        return orgs.describe_organization()["Organization"]
    except orgs.exceptions.AWSOrganizationsNotInUseException:
        return None


def pending_all_features_handshake(orgs):
    """Return an open ENABLE_ALL_FEATURES handshake, if one exists."""
    pages = orgs.get_paginator("list_handshakes_for_organization").paginate(
        Filter={"ActionType": "ENABLE_ALL_FEATURES"}
    )
    for page in pages:
        for handshake in page["Handshakes"]:
            if handshake["State"] in ("REQUESTED", "OPEN"):
                return handshake
    return None


def enable_all_features(orgs, dry_run: bool) -> dict:
    org = describe_org(orgs)
    if org is None:
        raise Skip(
            "No organization found for these credentials. Create one first "
            "(aws organizations create-organization --feature-set ALL) or "
            "point the script at the management account."
        )

    log(f"Organization {org['Id']} (management account {org['MasterAccountId']})")

    if org["FeatureSet"] == "ALL":
        log("  feature set: ALL — nothing to do")
        return org

    log(f"  feature set: {org['FeatureSet']} — needs to be ALL")

    existing = pending_all_features_handshake(orgs)
    if existing is not None:
        raise Skip(
            f"An ENABLE_ALL_FEATURES handshake is already open ({existing['Id']}, "
            f"state {existing['State']}). Every invited member account must accept "
            "it before all features take effect."
        )

    if dry_run:
        raise Skip("[dry-run] would call organizations:EnableAllFeatures — stopping here.")

    handshake = orgs.enable_all_features()["Handshake"]
    log(f"  opened handshake {handshake['Id']} (state {handshake['State']})")
    raise Skip(
        "All features are pending. Each invited member account must accept the "
        f"handshake (Organizations console, or `aws organizations accept-handshake "
        f"--handshake-id {handshake['Id']}` from that account). Re-run this script "
        "afterwards."
    )


# --- step 2: policy types ---------------------------------------------------


def get_root(orgs):
    roots = orgs.list_roots()["Roots"]
    if not roots:
        raise Skip("Organization has no root — cannot enable a policy type.")
    return roots[0]


def policy_type_status(root, policy_type: str) -> str | None:
    for entry in root.get("PolicyTypes", []):
        if entry["Type"] == policy_type:
            return entry["Status"]
    return None


def enable_policy_type(
    orgs, policy_type: str, dry_run: bool, wait: bool, timeout: int
) -> None:
    root = get_root(orgs)
    root_id = root["Id"]
    status = policy_type_status(root, policy_type)
    log(f"Root {root_id} ({root['Name']}) — {policy_type}: {status or 'not enabled'}")

    if status == "ENABLED":
        log("  already enabled — nothing to do")
        return

    if status != "PENDING_ENABLE":
        if dry_run:
            log(f"  [dry-run] would call organizations:EnablePolicyType on {root_id}")
            return
        try:
            orgs.enable_policy_type(RootId=root_id, PolicyType=policy_type)
            log("  enable requested")
        except orgs.exceptions.PolicyTypeAlreadyEnabledException:
            log("  already enabled — nothing to do")
            return

    if not wait:
        return

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = policy_type_status(get_root(orgs), policy_type)
        if status == "ENABLED":
            log("  status: ENABLED")
            return
        log(f"  status: {status} — waiting")
        time.sleep(POLL_SECONDS)

    raise Skip(f"Timed out after {timeout}s waiting for {policy_type} to enable.")


# --- steps 3 and 4: centralized root access management ----------------------


def enable_trusted_access(orgs, dry_run: bool) -> None:
    enabled = {
        service["ServicePrincipal"]
        for page in orgs.get_paginator(
            "list_aws_service_access_for_organization"
        ).paginate()
        for service in page["EnabledServicePrincipals"]
    }
    for principal in TRUSTED_SERVICE_PRINCIPALS:
        if principal in enabled:
            log(f"Trusted access for {principal}: already enabled")
        elif dry_run:
            log(f"Trusted access for {principal}: [dry-run] would enable")
        else:
            orgs.enable_aws_service_access(ServicePrincipal=principal)
            log(f"Trusted access for {principal}: enabled")


def enable_root_features(iam, dry_run: bool) -> None:
    enabled = set(iam.list_organizations_features().get("EnabledFeatures", []))
    for feature in REQUIRED_FEATURES:
        if feature in enabled:
            log(f"IAM feature {feature}: already enabled")
        elif dry_run:
            log(f"IAM feature {feature}: [dry-run] would enable")
        elif feature == "RootCredentialsManagement":
            iam.enable_organizations_root_credentials_management()
            log(f"IAM feature {feature}: enabled")
        else:
            iam.enable_organizations_root_sessions()
            log(f"IAM feature {feature}: enabled")


# --- step 5: security contact -----------------------------------------------


def set_security_contact(
    account_api, orgs, management_account_id: str, email: str, dry_run: bool
) -> None:
    primary = account_api.get_contact_information()["ContactInformation"]
    wanted = {
        "EmailAddress": email,
        "Name": primary["FullName"],
        "PhoneNumber": primary["PhoneNumber"],
        "Title": "Security",
    }
    # The management account must be addressed implicitly, without an AccountId.
    targets = [(management_account_id, {})] + [
        (account["Id"], {"AccountId": account["Id"]})
        for account in member_accounts(orgs, management_account_id)
    ]
    for account_id, target in targets:
        try:
            current = account_api.get_alternate_contact(
                AlternateContactType="SECURITY", **target
            )["AlternateContact"]
        except account_api.exceptions.ResourceNotFoundException:
            current = {}
        except ClientError:
            # Member lookups fail until step 3 has enabled trusted access.
            if not dry_run:
                raise
            current = {}

        if all(current.get(key) == value for key, value in wanted.items()):
            log(f"Security contact for {account_id}: already set")
        elif dry_run:
            log(f"Security contact for {account_id}: [dry-run] would set")
        else:
            account_api.put_alternate_contact(
                AlternateContactType="SECURITY", **wanted, **target
            )
            log(f"Security contact for {account_id}: set")


# --- step 6: member account root credential audit ---------------------------


def member_accounts(orgs, management_account_id: str) -> list[dict]:
    accounts = [
        account
        for page in orgs.get_paginator("list_accounts").paginate()
        for account in page["Accounts"]
        if account["Status"] == "ACTIVE" and account["Id"] != management_account_id
    ]
    return sorted(accounts, key=lambda account: account["Id"])


def root_session(session, sts, account_id: str, policy_arn: str):
    """Return an IAM client authenticated as the target account's root user."""
    credentials = sts.assume_root(
        TargetPrincipal=account_id,
        TaskPolicyArn={"arn": policy_arn},
        DurationSeconds=900,
    )["Credentials"]
    return session.client(
        "iam",
        region_name="us-east-1",
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"],
    )


def audit_account(root_iam) -> dict:
    try:
        root_iam.get_login_profile()
        has_password = True
    except root_iam.exceptions.NoSuchEntityException:
        has_password = False

    return {
        "password": has_password,
        "access_keys": [
            key["AccessKeyId"] for key in root_iam.list_access_keys()["AccessKeyMetadata"]
        ],
        "certificates": [
            cert["CertificateId"]
            for cert in root_iam.list_signing_certificates()["Certificates"]
        ],
        "mfa_devices": [
            device["SerialNumber"] for device in root_iam.list_mfa_devices()["MFADevices"]
        ],
    }


def describe_findings(findings: dict) -> str:
    parts = []
    if findings["password"]:
        parts.append("console password")
    if findings["access_keys"]:
        parts.append(f"{len(findings['access_keys'])} access key(s)")
    if findings["certificates"]:
        parts.append(f"{len(findings['certificates'])} signing certificate(s)")
    if findings["mfa_devices"]:
        parts.append(f"{len(findings['mfa_devices'])} MFA device(s)")
    return ", ".join(parts) if parts else "none"


def delete_credentials(root_iam, findings: dict) -> None:
    if findings["password"]:
        root_iam.delete_login_profile()
        log("    deleted console password")
    for key_id in findings["access_keys"]:
        root_iam.delete_access_key(AccessKeyId=key_id)
        log(f"    deleted access key {key_id}")
    for cert_id in findings["certificates"]:
        root_iam.delete_signing_certificate(CertificateId=cert_id)
        log(f"    deleted signing certificate {cert_id}")
    for serial in findings["mfa_devices"]:
        # DeactivateMFADevice acts on the root user itself, so the task policy
        # allows it. Deleting the leftover virtual MFA device object is not
        # possible from a root session at all: its resource ARN is
        # arn:aws:iam::<account>:mfa/<name>, and IAMDeleteRootUserCredentials
        # denies every action on anything other than arn:aws:iam::*:root.
        root_iam.deactivate_mfa_device(SerialNumber=serial)
        log(f"    detached MFA device {serial}")
        if serial.startswith("arn:"):
            log(
                "      note: the virtual MFA device object still exists and is now "
                "unattached. Delete it with an IAM principal in that account if you "
                "want the name freed."
            )


def audit_member_accounts(session, orgs, sts, management_account_id: str, delete: bool) -> int:
    accounts = member_accounts(orgs, management_account_id)
    log(f"\nAuditing {len(accounts)} active member account(s)")

    policy_arn = DELETE_POLICY if delete else AUDIT_POLICY
    remaining = 0

    for account in accounts:
        label = f"  {account['Id']} ({account['Name']})"
        try:
            root_iam = root_session(session, sts, account["Id"], policy_arn)
            findings = audit_account(root_iam)
        except ClientError as exc:
            log(f"{label}: could not inspect — {exc.response['Error']['Code']}")
            remaining += 1
            continue

        summary = describe_findings(findings)
        log(f"{label}: {summary}")

        if summary == "none":
            continue
        if not delete:
            remaining += 1
            continue

        try:
            delete_credentials(root_iam, findings)
        except ClientError as exc:
            log(f"    deletion failed — {exc}")
            remaining += 1

    return remaining


# --- entry point ------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", help="AWS profile to use")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="report what would change without calling any mutating API",
    )
    parser.add_argument(
        "--no-wait",
        action="store_true",
        help="do not poll for the policy type to finish enabling",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=300,
        help="seconds to wait for the policy type to enable (default: 300)",
    )
    parser.add_argument(
        "--security-contact-email",
        help="set this address as the security contact on every active account",
    )
    parser.add_argument(
        "--skip-audit",
        action="store_true",
        help="stop after enabling org features, do not walk member accounts",
    )
    parser.add_argument(
        "--delete-credentials",
        action="store_true",
        help="delete the root credentials found in each member account",
    )
    parser.add_argument(
        "--yes",
        action="store_true",
        help="skip the confirmation prompt for --delete-credentials",
    )
    args = parser.parse_args()

    delete = args.delete_credentials and not args.dry_run
    if delete and not args.yes:
        log(
            "This deletes root passwords, access keys, signing certificates and MFA\n"
            "devices in every active member account. Recovering root access afterwards\n"
            "requires an AssumeRoot session or AWS Support."
        )
        if input("Type 'delete' to continue: ").strip() != "delete":
            log("Aborted.")
            return 1

    session = boto3.Session(profile_name=args.profile)
    # Organizations, IAM and STS are global services fronted by us-east-1.
    orgs = session.client("organizations", region_name="us-east-1")
    iam = session.client("iam", region_name="us-east-1")
    sts = session.client("sts", region_name="us-east-1")
    account_api = session.client("account", region_name="us-east-1")

    remaining = 0
    try:
        org = enable_all_features(orgs, args.dry_run)
        for policy_type in POLICY_TYPES:
            enable_policy_type(
                orgs, policy_type, args.dry_run, not args.no_wait, args.timeout
            )
        enable_trusted_access(orgs, args.dry_run)
        enable_root_features(iam, args.dry_run)
        if args.security_contact_email:
            set_security_contact(
                account_api,
                orgs,
                org["MasterAccountId"],
                args.security_contact_email,
                args.dry_run,
            )

        if args.dry_run or args.skip_audit:
            log("\nSkipping the member account audit.")
        else:
            remaining = audit_member_accounts(
                session, orgs, sts, org["MasterAccountId"], delete
            )
    except Skip as skip:
        log(f"\n{skip}")
        return 1
    except ClientError as exc:
        log(f"\nAWS API error: {exc}")
        return 2

    if remaining:
        log(
            f"\n{remaining} account(s) still hold root credentials or could not be "
            "inspected. The SCPs can still be deployed."
        )
        return 1

    log("\nOrganization is ready — the stacks in this directory can be deployed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
