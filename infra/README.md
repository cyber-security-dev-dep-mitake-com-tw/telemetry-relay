# IaC policy
Run **locally**. No cloud resources, billing plans, or credentials are created.
```sh
terraform -chdir=infra init
terraform -chdir=infra apply -var='enabled_targets=["axiom-hec"]'
terraform -chdir=infra output -json policy > config/policy.local.json
```
Budget caps are versioned in config/policy.json, reviewed via Git. Use an isolated account with a verified no-overage plan; never rely on the local ledger as a vendor billing guarantee. Provider resource provisioning, usage reconciliation, policy expiry and actual hard-limit APIs are future work.
