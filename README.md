# aws_stuff

The baseline setup for my personal AWS organization, written as CloudFormation.

It covers the boring but important things:

- **Guardrails:** limits which regions can be used, blocks root in member accounts, and stops accounts from leaving the org
- **Sign-in:** an admin role and a read-only role for every account
- **Cost alerts:** an email when spending goes over a small monthly budget or does something odd
- **Audit log:** a record of management activity across all accounts, kept in one place
- **Public access:** S3 buckets can't be made public, and anything shared outside the org gets flagged

## Using it

Copy `local.mk.example` to `local.mk` and fill in your own values. Then:

```sh
make                               # list everything you can run
make bootstrap                     # turn on the org features the stacks need
make deploy-management DRY_RUN=1   # preview the changes
make deploy-management             # deploy them
```

Deploys go through `aws-cfnd`, a small personal wrapper around CloudFormation that isn't included here.
