baseline setup for my aws org

- **Guardrails:** limits regions, blocks root, stops accounts from leaving the org
- **Sign-in:** admin role and read-only roles
- **Cost alerts:** ...
- **Audit log:** org trail
- **Public access:** S3, external 

## use

Copy `local.mk.example` to `local.mk` and fill in your own values. Then:

```sh
make                               # list everything you can run
make bootstrap                     # turn on the org features the stacks need
make deploy-management DRY_RUN=1   # preview the changes
make deploy-management             # deploy them
```

uses [cfnd](https://github.com/samdixon/bin/blob/main/aws-cfnd)
