# CloudFormation and AWS CDK

blastradius reads a CloudFormation **change set** (the output of `aws cloudformation describe-change-set`) and reports what the change can break: data loss, downtime, failed updates and widened security. AWS CDK deploys through CloudFormation, so the same input covers CDK apps.

```text
$ blastradius cloudformation changeset.json
blastradius · cloudformation · 1 replace
[CRITICAL] CFN001  OrdersDb1A2B3C4D
           Database will be replaced (data loss)
           - Engine: "mysql" → "postgres" (requires recreation: Always)
           - replacement: True
           - policy action: ReplaceAndDelete
```

## Getting the change set JSON

### Plain CloudFormation

```bash
aws cloudformation create-change-set \
  --stack-name shop-prd --change-set-name blastradius \
  --template-body file://template.yaml --capabilities CAPABILITY_NAMED_IAM
aws cloudformation wait change-set-create-complete \
  --stack-name shop-prd --change-set-name blastradius
aws cloudformation describe-change-set \
  --stack-name shop-prd --change-set-name blastradius \
  --include-property-values > changeset.json
blastradius cloudformation changeset.json --fail-on high
```

Always pass `--include-property-values`. Without it the response has no `BeforeContext`/`AfterContext` and no `BeforeValue`/`AfterValue`, and only the replacement and removal rules can run (see [What needs property values](#what-needs-property-values)).

Creating a change set does not change the stack. Delete it afterwards if you do not execute it:

```bash
aws cloudformation delete-change-set --stack-name shop-prd --change-set-name blastradius
```

### AWS CDK

`cdk diff` creates a change set internally but deletes it again, so there is nothing to describe. Use `cdk deploy` in prepare mode, which creates the change set and stops before executing it ([cdk deploy reference](https://docs.aws.amazon.com/cdk/v2/guide/ref-cli-cmd-deploy.html)):

```bash
npx cdk deploy ShopPrd --method=prepare-change-set --change-set-name blastradius
aws cloudformation describe-change-set \
  --stack-name ShopPrd --change-set-name blastradius \
  --include-property-values > changeset.json
blastradius cloudformation changeset.json --fail-on high
```

- Older CDK CLI versions spell the prepare mode `--no-execute`.
- `--stack-name` is the deployed CloudFormation stack name. It is the construct ID unless the stack sets `stackName`, and stacks inside a stage are named `<Stage>-<Stack>`. `cdk list --long` shows the names.
- Prepare mode still builds and publishes assets (Lambda code, container images) to the bootstrap bucket and repository, and needs the same deploy role as a real deployment.
- For a stack that does not exist yet, CloudFormation creates it in `REVIEW_IN_PROGRESS`. Every resource is an `Add`, so only the rules that look at new resources (public exposure, world-open ingress, IAM) can fire.
- Run once per stack. With several stacks, run blastradius per change set file.

### Pagination

A large change set comes back in pages: a response with `NextToken` has more. Fetch every page and put them in one file, either as a JSON array or simply written one after another:

```bash
args=(--stack-name ShopPrd --change-set-name blastradius --include-property-values)
token=""
: > changeset.json
while :; do
  page=$(aws cloudformation describe-change-set "${args[@]}" ${token:+--next-token "$token"})
  echo "$page" >> changeset.json
  token=$(echo "$page" | jq -r '.NextToken // empty')
  [ -z "$token" ] && break
done
```

Pages that share a `ChangeSetId` are merged.

### Nested stacks

A change to a nested stack (`AWS::CloudFormation::Stack`, including CDK `NestedStack`) carries the nested change set's ID in `ResourceChange.ChangeSetId`. Its resources are not in the parent response. Describe each nested change set the same way and append it to the same file:

```bash
aws cloudformation describe-change-set --change-set-name "<nested ChangeSetId ARN>" \
  --include-property-values >> changeset.json
```

Resources from a nested change set are reported as `<parent logical ID>/<logical ID>`. When a nested change set is referenced but not included, blastradius adds an informational `CFN090` finding so the gap is visible.

## Rules

| Id | Category | Catches |
|---|---|---|
| `CFN001` | data-loss | Removal or replacement of stateful resources (RDS, Aurora, DynamoDB, S3, EBS, EFS, FSx, ElastiCache, MemoryDB, OpenSearch, Redshift, DocumentDB, Neptune, Kinesis, MSK, MQ, KMS keys, secrets, Cognito user pools, backup vaults, ECR …), with the properties that require recreation. `PolicyAction` Retain or Snapshot lowers the severity to high and says what happens to the old resource. SQS queues and log groups are medium. |
| `CFN002` | data-loss | Safety nets removed: `DeletionProtection(Enabled)` off, `BackupRetentionPeriod` 0, point-in-time recovery off, bucket versioning suspended, snapshot retention 0, `EmptyOnDelete` on, `DeletionPolicy` from Retain/Snapshot to Delete |
| `CFN003` | downtime | Replacement of traffic-bearing resources (load balancers, listeners, target groups, CloudFront, API Gateway, EC2 instances, Elastic IPs, NAT gateways, ECS services, EKS clusters and node groups, Auto Scaling groups, hosted zones, Lambda functions …); DNS records removed |
| `CFN004` | downtime | Any other replacement (medium) or removal (low) |
| `CFN005` | apply-failure | Replacement of a resource whose custom name (`BucketName`, `TableName`, `DBInstanceIdentifier`, load balancer `Name` …) stays the same. CloudFormation creates the replacement first and it needs that name, so the update fails and rolls back. |
| `CFN010` | security | `AWS::EC2::SecurityGroup` / `SecurityGroupIngress` newly open to `0.0.0.0/0` or `::/0` (critical for SSH, RDP, databases, all ports; HTTP/HTTPS alone is fine) |
| `CFN011` | security | New policy statements with `*` on `*`, `service:*`, `iam:*`, `NotAction`, or `Principal: "*"` without a `Condition` in IAM policies, role trust and inline policies, S3 bucket, KMS key, SQS, SNS, Secrets Manager, ECR and OpenSearch policies; `AdministratorAccess` / `IAMFullAccess` added to `ManagedPolicyArns` |
| `CFN012` | security | `PubliclyAccessible` turned on, S3 public access block weakened, public canned ACLs, Lambda function URLs with `AuthType: NONE` |
| `CFN013` | security | Encryption at rest or in transit turned off or removed (`StorageEncrypted`, `Encrypted`, `BucketEncryption`, ElastiCache, OpenSearch, Kinesis, SNS, SQS, HTTPS/TLS listeners) |
| `CFN014` | reliability | CloudTrail `IsLogging` off, multi-region or log validation off, trail / flow log / Config recorder / GuardDuty / Security Hub removed, `MultiAZ` or ElastiCache failover off |
| `CFN090` | reliability (info) | A nested stack's change set is referenced but not included in the input |

Only what the change makes worse is reported: an ingress rule or policy statement that already existed is not flagged again.

### How replacement is read

- `Replacement: True` → "will be replaced". `Replacement: Conditional` → "may be replaced": the outcome depends on the new value or on a value CloudFormation only resolves during execution. Conditional replacements are flagged at the same severity, because the risk is the same if it happens.
- The evidence lists every property with `RequiresRecreation: Always` or `Conditionally`, its old and new value when known, and whether it changed through a parameter or another resource.
- `PolicyAction` comes from `DeletionPolicy` (removal) and `UpdateReplacePolicy` (replacement): `Delete` / `ReplaceAndDelete` destroy the data, `Retain` / `ReplaceAndRetain` keep the old resource outside the stack (orphaned, still billed, and the stack now points at a new empty one), `Snapshot` / `ReplaceAndSnapshot` keep a final snapshot.
- Logical IDs are the addresses. In CDK they end with a hash of the construct path, so renaming or moving a construct shows up as a removal plus an addition. The remediation points to `overrideLogicalId` for that case.

## What needs property values

| Works without `--include-property-values` | Needs it |
|---|---|
| `CFN001`, `CFN003`, `CFN004` (from `Action`, `Replacement`, `Details[].Target.RequiresRecreation`, `PolicyAction`), `CFN090`, the medium `CFN002` "DeletionPolicy changed" note (from `Scope`) | `CFN002` (values), `CFN005`, `CFN010`, `CFN011`, `CFN012`, `CFN013`, `CFN014` (except removals) |

When values are missing the value-based rules stay silent. They never guess.

Values are read from `BeforeContext`/`AfterContext` (the resource's full properties) when present, otherwise from `Details[].Target.BeforeValue`/`AfterValue`. Templates often carry booleans and numbers as strings (`"true"`, `"7"`); both forms are understood.

`DeletionPolicy` and `UpdateReplacePolicy` are resource attributes, not properties. A change to them appears in `Scope` and as a `Details` entry with `Attribute: DeletionPolicy`. When CloudFormation includes the old and new values, a move from Retain/Snapshot to Delete is a high `CFN002`; when it only reports that the attribute changed, blastradius raises a medium `CFN002` asking you to check the template diff. RDS clusters and standalone instances default to Snapshot when no policy is set.

## Secrets

Findings end up in pull request comments, so values are filtered before they are printed:

- Properties whose names look secret (`MasterUserPassword`, `SecretString`, `Password`, `Token`, `PrivateKey`, `UserData`, `KeyMaterial`, `PreSharedKey`, `ConnectionString`, `DatabaseUrl`, `Environment` …) are shown as `(sensitive)`.
- For properties that require recreation, values are printed only for identifier-like properties (`Engine`, `EngineVersion`, `DBInstanceClass`, `AvailabilityZone`, names, ports, CIDRs, numbers, booleans) and only when they do not look like a URL, connection string, token or key. Anything else is reported as `<Property> changed (requires recreation: …)`.
- Values CloudFormation masks (`****`, used for `NoEcho` parameters) are shown as `(sensitive)`, and `{{resolve:...}}` dynamic references as `(dynamic reference)`.
- `{{changeSet:KNOWN_AFTER_APPLY}}` placeholders are shown as `(known after apply)`.
- Long values are cut at 80 characters, and nested objects are collapsed to `{n keys}`.
- Contexts are never printed whole; only the specific property that triggered a rule is.

## Limitations

- One stack per run. Cross-stack effects (exports and imports, SSM parameters read by other stacks) are not followed.
- Nested change sets are only analyzed when you include them (see above).
- `Action: Dynamic` resources and properties with `Evaluation: Dynamic` are reported with what CloudFormation knows at change set time; values resolved during execution are not checked.
- Rules about property values only see what CloudFormation puts in the change set. A value that CloudFormation truncates (very large policies) may be missed.
- CDK `--require-approval broadening` already stops on wider IAM and security group changes during `cdk deploy`; blastradius covers the same ground for review before merge, plus data loss and downtime.
