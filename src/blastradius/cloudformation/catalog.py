"""CloudFormation resource type catalogs. Extend these tables to teach the rules about more types."""

from __future__ import annotations

from ..model import Severity

_DB = "Database"
_S3_NOTE = "CloudFormation cannot delete a bucket that still holds objects, so the stack operation fails instead."
_KMS_NOTE = ("Deleting a key schedules it for deletion; once the window ends, everything encrypted with it "
             "becomes permanently unreadable.")
_SECRET_NOTE = "The secret enters its recovery window, then every stored version is gone."
_QUEUE_NOTE = "Messages not yet consumed are lost."

# Stateful resources (CFN001). type -> (noun for titles, note, severity when the data is deleted).
STATEFUL: dict[str, tuple[str, str, Severity]] = {
    "AWS::RDS::DBInstance": (_DB, "", Severity.CRITICAL),
    "AWS::RDS::DBCluster": ("Database cluster", "", Severity.CRITICAL),
    "AWS::RDS::GlobalCluster": ("Global database cluster", "", Severity.CRITICAL),
    "AWS::DocDB::DBCluster": ("DocumentDB cluster", "", Severity.CRITICAL),
    "AWS::DocDBElastic::Cluster": ("DocumentDB cluster", "", Severity.CRITICAL),
    "AWS::Neptune::DBCluster": ("Neptune cluster", "", Severity.CRITICAL),
    "AWS::Redshift::Cluster": ("Redshift cluster", "", Severity.CRITICAL),
    "AWS::RedshiftServerless::Namespace": ("Redshift namespace", "", Severity.CRITICAL),
    "AWS::DynamoDB::Table": ("DynamoDB table", "", Severity.CRITICAL),
    "AWS::DynamoDB::GlobalTable": ("DynamoDB global table", "", Severity.CRITICAL),
    "AWS::Cassandra::Keyspace": ("Keyspaces keyspace", "", Severity.CRITICAL),
    "AWS::Cassandra::Table": ("Keyspaces table", "", Severity.CRITICAL),
    "AWS::Timestream::Database": ("Timestream database", "", Severity.CRITICAL),
    "AWS::Timestream::Table": ("Timestream table", "", Severity.CRITICAL),
    "AWS::QLDB::Ledger": ("QLDB ledger", "", Severity.CRITICAL),
    "AWS::OpenSearchService::Domain": ("OpenSearch domain", "", Severity.CRITICAL),
    "AWS::Elasticsearch::Domain": ("Elasticsearch domain", "", Severity.CRITICAL),
    "AWS::ElastiCache::CacheCluster": ("ElastiCache cluster", "", Severity.CRITICAL),
    "AWS::ElastiCache::ReplicationGroup": ("ElastiCache replication group", "", Severity.CRITICAL),
    "AWS::ElastiCache::ServerlessCache": ("ElastiCache cache", "", Severity.CRITICAL),
    "AWS::MemoryDB::Cluster": ("MemoryDB cluster", "", Severity.CRITICAL),
    "AWS::S3::Bucket": ("S3 bucket", _S3_NOTE, Severity.CRITICAL),
    "AWS::S3Express::DirectoryBucket": ("S3 directory bucket", _S3_NOTE, Severity.CRITICAL),
    "AWS::EC2::Volume": ("EBS volume", "", Severity.CRITICAL),
    "AWS::EFS::FileSystem": ("EFS file system", "", Severity.CRITICAL),
    "AWS::FSx::FileSystem": ("FSx file system", "", Severity.CRITICAL),
    "AWS::Backup::BackupVault": ("Backup vault", "Recovery points in the vault are lost.", Severity.CRITICAL),
    "AWS::ECR::Repository": ("ECR repository", "All images in the repository are deleted.", Severity.CRITICAL),
    "AWS::CodeCommit::Repository": ("CodeCommit repository", "", Severity.CRITICAL),
    "AWS::Glue::Database": ("Glue database", "Table definitions in the catalog are lost.", Severity.CRITICAL),
    "AWS::Glue::Table": ("Glue table", "", Severity.CRITICAL),
    "AWS::Kinesis::Stream": ("Kinesis stream", "Records not yet consumed are lost.", Severity.CRITICAL),
    "AWS::MSK::Cluster": ("MSK cluster", "", Severity.CRITICAL),
    "AWS::MSK::ServerlessCluster": ("MSK cluster", "", Severity.CRITICAL),
    "AWS::AmazonMQ::Broker": ("MQ broker", _QUEUE_NOTE, Severity.CRITICAL),
    "AWS::KMS::Key": ("KMS key", _KMS_NOTE, Severity.CRITICAL),
    "AWS::KMS::ReplicaKey": ("KMS key", _KMS_NOTE, Severity.CRITICAL),
    "AWS::SecretsManager::Secret": ("Secret", _SECRET_NOTE, Severity.CRITICAL),
    "AWS::Cognito::UserPool": ("Cognito user pool", "All users and their credentials are lost.", Severity.CRITICAL),
    # Data here is usually transient or reproducible.
    "AWS::SQS::Queue": ("SQS queue", _QUEUE_NOTE, Severity.MEDIUM),
    "AWS::Logs::LogGroup": ("Log group", "Stored log events are deleted.", Severity.MEDIUM),
}

# Traffic-bearing or compute resources (CFN003). Replacing one changes its endpoint (IP, DNS name, ARN,
# ID) and drops connections when the old one is deleted. type -> noun for titles.
TRAFFIC: dict[str, str] = {
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "Load balancer",
    "AWS::ElasticLoadBalancingV2::Listener": "Load balancer listener",
    "AWS::ElasticLoadBalancingV2::ListenerRule": "Listener rule",
    "AWS::ElasticLoadBalancingV2::TargetGroup": "Target group",
    "AWS::ElasticLoadBalancing::LoadBalancer": "Load balancer",
    "AWS::CloudFront::Distribution": "CloudFront distribution",
    "AWS::GlobalAccelerator::Accelerator": "Global Accelerator",
    "AWS::CertificateManager::Certificate": "Certificate",
    "AWS::ApiGateway::RestApi": "API Gateway API",
    "AWS::ApiGateway::Stage": "API Gateway stage",
    "AWS::ApiGateway::DomainName": "API Gateway domain",
    "AWS::ApiGateway::BasePathMapping": "API Gateway base path mapping",
    "AWS::ApiGatewayV2::Api": "API Gateway API",
    "AWS::ApiGatewayV2::Stage": "API Gateway stage",
    "AWS::ApiGatewayV2::DomainName": "API Gateway domain",
    "AWS::ApiGatewayV2::ApiMapping": "API Gateway mapping",
    "AWS::Route53::HostedZone": "Hosted zone",
    "AWS::EC2::Instance": "EC2 instance",
    "AWS::AutoScaling::AutoScalingGroup": "Auto Scaling group",
    "AWS::ECS::Service": "ECS service",
    "AWS::ECS::Cluster": "ECS cluster",
    "AWS::EKS::Cluster": "EKS cluster",
    "AWS::EKS::Nodegroup": "EKS node group",
    "AWS::Lambda::Function": "Lambda function",
    "AWS::AppRunner::Service": "App Runner service",
    "AWS::RDS::DBProxy": "RDS proxy",
    "AWS::EC2::EIP": "Elastic IP",
    "AWS::EC2::EIPAssociation": "Elastic IP association",
    "AWS::EC2::NatGateway": "NAT gateway",
    "AWS::EC2::InternetGateway": "Internet gateway",
    "AWS::EC2::VPC": "VPC",
    "AWS::EC2::Subnet": "Subnet",
    "AWS::EC2::VPCPeeringConnection": "VPC peering",
    "AWS::EC2::TransitGateway": "Transit gateway",
    "AWS::EC2::TransitGatewayAttachment": "Transit gateway attachment",
    "AWS::EC2::TransitGatewayVpcAttachment": "Transit gateway attachment",
    "AWS::EC2::VPNConnection": "VPN connection",
    "AWS::EC2::VPNGateway": "VPN gateway",
}

# DNS records (CFN003): removing one makes a name stop resolving.
DNS_RECORDS: frozenset[str] = frozenset({"AWS::Route53::RecordSet", "AWS::Route53::RecordSetGroup"})

# Resources that are replaced or removed routinely; generic findings (CFN004) skip them.
INERT: frozenset[str] = frozenset({
    "AWS::CDK::Metadata",
    "AWS::ApiGateway::Deployment",          # replaced on every API change by design
    "AWS::Lambda::Version",                 # CDK publishes a new version (new logical ID) per code change
    "AWS::CloudFormation::WaitConditionHandle",
    "AWS::CloudFormation::WaitCondition",
})

# Custom-name properties (CFN005). CloudFormation cannot replace a resource whose custom name stays the
# same: the new resource would need the name the old one still holds, so the update fails and rolls back.
NAME_PROPERTIES: dict[str, str] = {
    "AWS::S3::Bucket": "BucketName",
    "AWS::DynamoDB::Table": "TableName",
    "AWS::RDS::DBInstance": "DBInstanceIdentifier",
    "AWS::RDS::DBCluster": "DBClusterIdentifier",
    "AWS::Lambda::Function": "FunctionName",
    "AWS::SQS::Queue": "QueueName",
    "AWS::SNS::Topic": "TopicName",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "Name",
    "AWS::ElasticLoadBalancingV2::TargetGroup": "Name",
    "AWS::ECR::Repository": "RepositoryName",
    "AWS::Logs::LogGroup": "LogGroupName",
    "AWS::IAM::Role": "RoleName",
    "AWS::IAM::ManagedPolicy": "ManagedPolicyName",
    "AWS::ECS::Cluster": "ClusterName",
    "AWS::ECS::Service": "ServiceName",
    "AWS::Kinesis::Stream": "Name",
    "AWS::SecretsManager::Secret": "Name",
    "AWS::EC2::SecurityGroup": "GroupName",
    "AWS::ElastiCache::ReplicationGroup": "ReplicationGroupId",
    "AWS::OpenSearchService::Domain": "DomainName",
    "AWS::EKS::Cluster": "Name",
}

NESTED_STACK = "AWS::CloudFormation::Stack"
