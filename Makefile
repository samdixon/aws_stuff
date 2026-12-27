SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

# Account-specific values (gitignored). Copy local.mk.example to local.mk and
# fill it in; any other variable below can be overridden there too.
-include local.mk

REQUIRED_VARS := MGMT_ACCOUNT_ID ORG_ID ORG_ROOT_ID NOTIFICATION_EMAIL \
                 SSO_INSTANCE_ARN SSO_GROUP_ID SSO_ACCOUNT_IDS

# --- AWS & Organization configuration ---------------------------------------

PROFILE          ?=
REGION           := us-east-1

# Stack parameters
SCP_TARGET_IDS        ?= $(ORG_ROOT_ID)
HOME_REGIONS          ?= us-east-1,us-east-2
BEDROCK_REGIONS       ?= us-*
MONTHLY_LIMIT_USD     ?= 3
SECURITY_CONTACT_EMAIL ?= $(NOTIFICATION_EMAIL)
S3_BPA_TARGET_IDS     ?= $(ORG_ROOT_ID)
ANALYZER_REGIONS      ?= us-east-1 us-east-2
ORG_TRAIL_NAME        ?= org-trail
ORG_TRAIL_BUCKET      ?= org-cloudtrail-logs-$(MGMT_ACCOUNT_ID)
ORG_TRAIL_RETENTION   ?= 400
ORG_TRAIL_KMS         ?= false

# Deploy options:
#   DRY_RUN=1  show the change set and discard it without deploying
#   YES=1      skip interactive confirmation prompts
DRY_RUN ?=
YES     ?=

# --- Helpers ----------------------------------------------------------------

CFND             ?= $(HOME)/bin/aws-cfnd
AWS_PROFILE_FLAG := $(if $(PROFILE),--profile $(PROFILE),)
AWS              := aws $(AWS_PROFILE_FLAG) --region $(REGION)
CFND_FLAGS       := --region $(REGION) $(AWS_PROFILE_FLAG) \
                    $(if $(DRY_RUN),--dry-run,) \
                    $(if $(YES),--yes,)
MGMT_DIR         := by_account/management
MGMT_TEMPLATES   := $(wildcard $(MGMT_DIR)/*.yaml)
MGMT_STACKS      := scp-org-guardrails cost-alerts org-trail identity-center \
                    access-analyzer s3-public-access org-units

define deploy_stack
	$(CFND) $(2) --stack-name $(1) --protect $(CFND_FLAGS) $(3)
endef

# --- Meta targets -----------------------------------------------------------

.PHONY: help check-config check-mgmt-account validate lint status
help: ## Show available targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-26s\033[0m %s\n", $$1, $$2}'
	@echo ""
	@echo "Options:"
	@echo "  PROFILE=<aws-profile>      Use a named AWS CLI profile (default: ambient credentials)"
	@echo "  DRY_RUN=1                  Show change set and discard it without deploying"
	@echo "  YES=1                      Skip aws-cfnd confirmation prompts"

check-config: ## Verify the required local.mk values are set
	@: $(foreach v,$(REQUIRED_VARS),$(if $($(v)),,$(error $(v) is not set; see local.mk.example)))

check-mgmt-account: check-config ## Verify AWS credentials point at the management account
	@actual=$$($(AWS) sts get-caller-identity --query Account --output text); \
	if [ "$$actual" != "$(MGMT_ACCOUNT_ID)" ]; then \
		echo "ERROR: Active AWS account is $$actual, expected management account $(MGMT_ACCOUNT_ID)." >&2; \
		exit 1; \
	fi

validate: ## Validate all CloudFormation templates with AWS CLI
	@for tpl in $(MGMT_TEMPLATES); do \
		echo "==> Validating $$tpl"; \
		$(AWS) cloudformation validate-template --template-body "file://$$tpl" > /dev/null; \
	done
	@echo "All templates valid."

lint: ## Lint all CloudFormation templates using cfn-lint (via uvx)
	uvx cfn-lint $(MGMT_TEMPLATES)

status: ## Show status and termination protection of this repo's stacks
	@printf "%-24s %-20s %-10s %s\n" "STACK" "STATUS" "PROTECTED" "LAST UPDATED"
	@printf "%-24s %-20s %-10s %s\n" "-----" "------" "---------" "------------"
	@for stack in $(MGMT_STACKS); do \
		info=$$($(AWS) cloudformation describe-stacks --stack-name "$$stack" \
			--query 'Stacks[0].[StackStatus, EnableTerminationProtection, LastUpdatedTime || CreationTime]' \
			--output text 2>/dev/null || echo "NOT_DEPLOYED - -"); \
		status=$$(echo "$$info" | awk '{print $$1}'); \
		protected=$$(echo "$$info" | awk '{print $$2}'); \
		updated=$$(echo "$$info" | awk '{print $$3}'); \
		printf "%-24s %-20s %-10s %s\n" "$$stack" "$$status" "$$protected" "$$updated"; \
	done

# --- Organization bootstrap -------------------------------------------------

.PHONY: bootstrap-dry-run bootstrap
bootstrap-dry-run: check-mgmt-account ## Dry-run enable_org_features.py
	$(MGMT_DIR)/enable_org_features.py $(AWS_PROFILE_FLAG) \
		--security-contact-email $(SECURITY_CONTACT_EMAIL) --dry-run

bootstrap: check-mgmt-account ## Enable org prerequisites (policy types, trusted access, root management, security contact)
	$(MGMT_DIR)/enable_org_features.py $(AWS_PROFILE_FLAG) \
		--security-contact-email $(SECURITY_CONTACT_EMAIL)

# --- Management account stacks ----------------------------------------------

.PHONY: deploy-scp-org-guardrails deploy-cost-alerts deploy-org-trail deploy-identity-center \
	deploy-access-analyzer deploy-s3-public-access deploy-org-units deploy-scps deploy-management

deploy-scp-org-guardrails: check-mgmt-account ## Deploy consolidated scp-org-guardrails SCP stack
	$(call deploy_stack,scp-org-guardrails,$(MGMT_DIR)/scp-org-guardrails.yaml, \
		-p TargetIds=$(SCP_TARGET_IDS) \
		-p HomeRegions=$(HOME_REGIONS) \
		-p BedrockRegions=$(BEDROCK_REGIONS))

deploy-cost-alerts: check-mgmt-account ## Deploy cost-alerts budget & SNS stack
	$(call deploy_stack,cost-alerts,$(MGMT_DIR)/cost-alerts.yaml, \
		-p MonthlyLimitUsd=$(MONTHLY_LIMIT_USD) \
		-p NotificationEmail=$(NOTIFICATION_EMAIL))

deploy-org-trail: check-mgmt-account ## Deploy org-trail organization CloudTrail stack
	$(call deploy_stack,org-trail,$(MGMT_DIR)/org-trail.yaml, \
		-p TrailName=$(ORG_TRAIL_NAME) \
		-p LogBucketName=$(ORG_TRAIL_BUCKET) \
		-p OrganizationId=$(ORG_ID) \
		-p ManagementAccountId=$(MGMT_ACCOUNT_ID) \
		-p RetentionDays=$(ORG_TRAIL_RETENTION) \
		-p EnableKmsEncryption=$(ORG_TRAIL_KMS))

deploy-identity-center: check-mgmt-account ## Deploy identity-center permission sets & assignments stack
	$(call deploy_stack,identity-center,$(MGMT_DIR)/identity-center.yaml, \
		-p InstanceArn=$(SSO_INSTANCE_ARN) \
		-p GroupId=$(SSO_GROUP_ID) \
		-p AccountIds=$(SSO_ACCOUNT_IDS))

deploy-access-analyzer: check-mgmt-account ## Deploy access-analyzer stack in each home region
	@for region in $(ANALYZER_REGIONS); do \
		$(CFND) $(MGMT_DIR)/access-analyzer.yaml --stack-name access-analyzer --protect \
			$(CFND_FLAGS) --region $$region; \
	done

deploy-s3-public-access: check-mgmt-account ## Deploy s3-public-access organization S3 policy stack
	$(call deploy_stack,s3-public-access,$(MGMT_DIR)/s3-public-access.yaml, \
		-p TargetIds=$(S3_BPA_TARGET_IDS))

deploy-org-units: check-mgmt-account ## Deploy org-units organizational units stack
	$(call deploy_stack,org-units,$(MGMT_DIR)/org-units.yaml, \
		-p RootId=$(ORG_ROOT_ID))

deploy-scps: deploy-scp-org-guardrails ## Deploy all SCP stacks

deploy-management: deploy-scps deploy-cost-alerts deploy-org-trail deploy-identity-center \
	deploy-access-analyzer deploy-s3-public-access deploy-org-units ## Deploy all management account stacks
