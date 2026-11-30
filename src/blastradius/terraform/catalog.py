"""Resource type catalogs. Extend these tables to teach the rules about more resource types."""

from __future__ import annotations

from ..model import Severity

# --------------------------------------------------------------------------------------------------
# Stateful resources (TF001). Destroying one destroys stored data. type -> (noun for titles, note).
# The note is added to the finding detail when there is something type-specific to know.
# --------------------------------------------------------------------------------------------------
_DB = "Database"
_S3_NOTE = "If force_destroy is false and the bucket is not empty, the apply fails instead."
_KMS_NOTE = ("Deleting a key schedules it for deletion; once the window ends, everything encrypted "
             "with it becomes permanently unreadable.")
_SECRET_NOTE = "The secret enters its recovery window, then every stored version is gone."

STATEFUL: dict[str, tuple[str, str]] = {
    # AWS: relational and document databases
    "aws_db_instance": (_DB, ""),
    "aws_rds_cluster": ("Database cluster", ""),
    "aws_rds_global_cluster": ("Global database cluster", ""),
    "aws_docdb_cluster": ("DocumentDB cluster", ""),
    "aws_docdb_elastic_cluster": ("DocumentDB cluster", ""),
    "aws_neptune_cluster": ("Neptune cluster", ""),
    "aws_redshift_cluster": ("Redshift cluster", ""),
    "aws_redshiftserverless_namespace": ("Redshift namespace", ""),
    "aws_dynamodb_table": ("DynamoDB table", ""),
    "aws_dynamodb_global_table": ("DynamoDB global table", ""),
    "aws_keyspaces_keyspace": ("Keyspaces keyspace", ""),
    "aws_keyspaces_table": ("Keyspaces table", ""),
    "aws_timestreamwrite_database": ("Timestream database", ""),
    "aws_timestreamwrite_table": ("Timestream table", ""),
    "aws_qldb_ledger": ("QLDB ledger", ""),
    "aws_opensearch_domain": ("OpenSearch domain", ""),
    "aws_elasticsearch_domain": ("Elasticsearch domain", ""),
    "aws_elasticache_cluster": ("ElastiCache cluster", ""),
    "aws_elasticache_replication_group": ("ElastiCache replication group", ""),
    "aws_elasticache_serverless_cache": ("ElastiCache cache", ""),
    "aws_memorydb_cluster": ("MemoryDB cluster", ""),
    # AWS: storage
    "aws_s3_bucket": ("S3 bucket", _S3_NOTE),
    "aws_s3_directory_bucket": ("S3 directory bucket", _S3_NOTE),
    "aws_glacier_vault": ("Glacier vault", ""),
    "aws_ebs_volume": ("EBS volume", ""),
    "aws_ebs_snapshot": ("EBS snapshot", ""),
    "aws_db_snapshot": ("Database snapshot", ""),
    "aws_db_cluster_snapshot": ("Database cluster snapshot", ""),
    "aws_efs_file_system": ("EFS file system", ""),
    "aws_fsx_lustre_file_system": ("FSx file system", ""),
    "aws_fsx_windows_file_system": ("FSx file system", ""),
    "aws_fsx_ontap_file_system": ("FSx file system", ""),
    "aws_fsx_openzfs_file_system": ("FSx file system", ""),
    "aws_backup_vault": ("Backup vault", "Recovery points in the vault are lost."),
    "aws_ecr_repository": ("ECR repository", "All images in the repository are deleted."),
    "aws_codecommit_repository": ("CodeCommit repository", ""),
    "aws_cloudwatch_log_group": ("Log group", "Stored log events are deleted."),
    "aws_glue_catalog_database": ("Glue database", "Table definitions in the catalog are lost."),
    "aws_glue_catalog_table": ("Glue table", ""),
    # AWS: streams and queues hold unprocessed data
    "aws_kinesis_stream": ("Kinesis stream", "Records not yet consumed are lost."),
    "aws_msk_cluster": ("MSK cluster", ""),
    "aws_msk_serverless_cluster": ("MSK cluster", ""),
    "aws_mq_broker": ("MQ broker", "Messages not yet consumed are lost."),
    "aws_sqs_queue": ("SQS queue", "Messages not yet consumed are lost."),
    # AWS: keys, secrets, identities
    "aws_kms_key": ("KMS key", _KMS_NOTE),
    "aws_kms_external_key": ("KMS key", _KMS_NOTE),
    "aws_kms_replica_key": ("KMS key", _KMS_NOTE),
    "aws_secretsmanager_secret": ("Secret", _SECRET_NOTE),
    "aws_cognito_user_pool": ("Cognito user pool", "All users and their credentials are lost."),
    # Google Cloud
    "google_sql_database_instance": ("Cloud SQL instance", ""),
    "google_sql_database": (_DB, ""),
    "google_alloydb_cluster": ("AlloyDB cluster", ""),
    "google_spanner_instance": ("Spanner instance", ""),
    "google_spanner_database": ("Spanner database", ""),
    "google_bigtable_instance": ("Bigtable instance", ""),
    "google_bigtable_table": ("Bigtable table", ""),
    "google_firestore_database": ("Firestore database", ""),
    "google_bigquery_dataset": ("BigQuery dataset", ""),
    "google_bigquery_table": ("BigQuery table", ""),
    "google_redis_instance": ("Memorystore instance", ""),
    "google_storage_bucket": ("Storage bucket", "If force_destroy is false and the bucket is not empty, "
                                                "the apply fails instead."),
    "google_compute_disk": ("Disk", ""),
    "google_compute_region_disk": ("Disk", ""),
    "google_compute_snapshot": ("Disk snapshot", ""),
    "google_filestore_instance": ("Filestore instance", ""),
    "google_kms_crypto_key": ("KMS key", _KMS_NOTE),
    "google_secret_manager_secret": ("Secret", "Every stored version is deleted."),
    "google_artifact_registry_repository": ("Artifact Registry repository", "All stored artifacts are deleted."),
    # Azure
    "azurerm_storage_account": ("Storage account", "All blobs, files, queues and tables are deleted."),
    "azurerm_storage_container": ("Storage container", ""),
    "azurerm_storage_share": ("File share", ""),
    "azurerm_mssql_server": ("SQL server", "Every database on the server is deleted with it."),
    "azurerm_mssql_database": (_DB, ""),
    "azurerm_mssql_managed_instance": ("SQL managed instance", ""),
    "azurerm_sql_server": ("SQL server", "Every database on the server is deleted with it."),
    "azurerm_sql_database": (_DB, ""),
    "azurerm_postgresql_server": ("PostgreSQL server", ""),
    "azurerm_postgresql_database": (_DB, ""),
    "azurerm_postgresql_flexible_server": ("PostgreSQL server", ""),
    "azurerm_postgresql_flexible_server_database": (_DB, ""),
    "azurerm_mysql_server": ("MySQL server", ""),
    "azurerm_mysql_database": (_DB, ""),
    "azurerm_mysql_flexible_server": ("MySQL server", ""),
    "azurerm_mysql_flexible_database": (_DB, ""),
    "azurerm_mariadb_server": ("MariaDB server", ""),
    "azurerm_cosmosdb_account": ("Cosmos DB account", ""),
    "azurerm_cosmosdb_sql_database": ("Cosmos DB database", ""),
    "azurerm_cosmosdb_sql_container": ("Cosmos DB container", ""),
    "azurerm_cosmosdb_mongo_database": ("Cosmos DB database", ""),
    "azurerm_cosmosdb_mongo_collection": ("Cosmos DB collection", ""),
    "azurerm_redis_cache": ("Redis cache", ""),
    "azurerm_managed_disk": ("Managed disk", ""),
    "azurerm_snapshot": ("Disk snapshot", ""),
    "azurerm_key_vault": ("Key vault", "Keys, secrets and certificates in the vault are deleted."),
    "azurerm_key_vault_key": ("Key vault key", _KMS_NOTE),
    "azurerm_recovery_services_vault": ("Recovery services vault", "Recovery points are lost."),
    "azurerm_data_protection_backup_vault": ("Backup vault", "Recovery points are lost."),
    "azurerm_container_registry": ("Container registry", "All images in the registry are deleted."),
    "azurerm_log_analytics_workspace": ("Log Analytics workspace", "Stored logs are deleted."),
    "azurerm_kusto_cluster": ("Data Explorer cluster", ""),
    "azurerm_kusto_database": ("Data Explorer database", ""),
    # Kubernetes provider
    "kubernetes_persistent_volume_claim": ("PersistentVolumeClaim", "With a Delete reclaim policy the volume "
                                                                    "and its data go with it."),
    "kubernetes_persistent_volume_claim_v1": ("PersistentVolumeClaim", "With a Delete reclaim policy the "
                                                                       "volume and its data go with it."),
    "kubernetes_persistent_volume": ("PersistentVolume", ""),
    "kubernetes_persistent_volume_v1": ("PersistentVolume", ""),
    "kubernetes_namespace": ("Namespace", "Every object in the namespace, including volumes, is deleted."),
    "kubernetes_namespace_v1": ("Namespace", "Every object in the namespace, including volumes, is deleted."),
    # Containers: deleting one deletes everything inside it
    "azurerm_resource_group": ("Resource group", "Every resource in the group, with its data, is deleted with it."),
    "google_project": ("Project", "Every resource and all data in the project are shut down and deleted "
                                  "(recoverable for 30 days)."),
    "aws_cloudformation_stack": ("CloudFormation stack", "Every resource the stack created is deleted with it, "
                                                         "unless its DeletionPolicy is Retain."),
    "helm_release": ("Helm release", "Uninstalling the release deletes every object it installed, including "
                                     "volumes the chart created as PersistentVolumeClaims."),
    "aws_lightsail_database": (_DB, ""),
    # Oracle Cloud (OCI)
    "oci_database_autonomous_database": ("Autonomous Database", ""),
    "oci_database_db_system": ("DB system", "Every database on the DB system is deleted with it."),
    "oci_mysql_mysql_db_system": ("MySQL DB system", ""),
    "oci_psql_db_system": ("PostgreSQL DB system", ""),
    "oci_nosql_table": ("NoSQL table", ""),
    "oci_objectstorage_bucket": ("Object Storage bucket", "If the bucket is not empty, the apply fails instead."),
    "oci_core_volume": ("Block volume", ""),
    "oci_core_boot_volume": ("Boot volume", ""),
    "oci_file_storage_file_system": ("File system", ""),
    "oci_kms_vault": ("Vault", "Keys in the vault are scheduled for deletion with it."),
    "oci_kms_key": ("KMS key", _KMS_NOTE),
    # Alibaba Cloud
    "alicloud_db_instance": ("ApsaraDB RDS instance", ""),
    "alicloud_db_database": (_DB, ""),
    "alicloud_polardb_cluster": ("PolarDB cluster", ""),
    "alicloud_mongodb_instance": ("MongoDB instance", ""),
    "alicloud_kvstore_instance": ("Redis/Memcache instance", ""),
    "alicloud_ots_instance": ("Tablestore instance", ""),
    "alicloud_oss_bucket": ("OSS bucket", "If force_destroy is false and the bucket is not empty, "
                                          "the apply fails instead."),
    "alicloud_disk": ("Disk", ""),
    "alicloud_ecs_disk": ("Disk", ""),
    "alicloud_nas_file_system": ("NAS file system", ""),
    "alicloud_kms_key": ("KMS key", _KMS_NOTE),
    "alicloud_log_project": ("Log project", "Stored logs are deleted."),
    # Cloudflare
    "cloudflare_r2_bucket": ("R2 bucket", "Every object in the bucket is deleted."),
    "cloudflare_d1_database": ("D1 database", ""),
    "cloudflare_workers_kv_namespace": ("Workers KV namespace", "Every key in the namespace is deleted."),
    "cloudflare_queue": ("Queue", "Messages not yet consumed are lost."),
    "aws_s3_object": ("S3 object", "Without bucket versioning the object content is gone; Terraform only "
                                   "re-uploads it if it is still in the configuration."),
}

# TF001 severity per type when it is not CRITICAL. Releases and stacks may retain some of their data;
# a single object is usually re-creatable from the configuration.
STATEFUL_SEVERITY: dict[str, Severity] = {
    "aws_cloudformation_stack": Severity.HIGH,
    "helm_release": Severity.HIGH,
    "aws_s3_object": Severity.LOW,
}

# --------------------------------------------------------------------------------------------------
# Traffic-bearing or compute resources (TF003). Replacing one interrupts traffic or changes an
# endpoint (IP, DNS name, ARN) that other systems may depend on. type -> noun for titles.
# --------------------------------------------------------------------------------------------------
TRAFFIC: dict[str, str] = {
    # AWS: load balancing and edge
    "aws_lb": "Load balancer",
    "aws_alb": "Load balancer",
    "aws_elb": "Load balancer",
    "aws_lb_listener": "Load balancer listener",
    "aws_alb_listener": "Load balancer listener",
    "aws_lb_listener_rule": "Listener rule",
    "aws_lb_target_group": "Target group",
    "aws_alb_target_group": "Target group",
    "aws_cloudfront_distribution": "CloudFront distribution",
    "aws_globalaccelerator_accelerator": "Global Accelerator",
    "aws_acm_certificate": "Certificate",
    "aws_api_gateway_rest_api": "API Gateway API",
    "aws_api_gateway_stage": "API Gateway stage",
    "aws_api_gateway_domain_name": "API Gateway domain",
    "aws_api_gateway_base_path_mapping": "API Gateway base path mapping",
    "aws_apigatewayv2_api": "API Gateway API",
    "aws_apigatewayv2_stage": "API Gateway stage",
    "aws_apigatewayv2_domain_name": "API Gateway domain",
    "aws_apigatewayv2_api_mapping": "API Gateway mapping",
    "aws_route53_zone": "Hosted zone",
    # AWS: compute
    "aws_instance": "EC2 instance",
    "aws_autoscaling_group": "Auto Scaling group",
    "aws_ecs_service": "ECS service",
    "aws_ecs_cluster": "ECS cluster",
    "aws_eks_cluster": "EKS cluster",
    "aws_eks_node_group": "EKS node group",
    "aws_lambda_function": "Lambda function",
    "aws_apprunner_service": "App Runner service",
    "aws_elastic_beanstalk_environment": "Beanstalk environment",
    "aws_rds_cluster_instance": "Database instance",
    "aws_neptune_cluster_instance": "Database instance",  # data lives in the cluster, not the instance
    "aws_docdb_cluster_instance": "Database instance",
    "aws_db_proxy": "RDS proxy",
    # AWS: network paths
    "aws_eip": "Elastic IP",
    "aws_eip_association": "Elastic IP association",
    "aws_nat_gateway": "NAT gateway",
    "aws_internet_gateway": "Internet gateway",
    "aws_vpc": "VPC",
    "aws_subnet": "Subnet",
    "aws_vpc_peering_connection": "VPC peering",
    "aws_ec2_transit_gateway": "Transit gateway",
    "aws_ec2_transit_gateway_vpc_attachment": "Transit gateway attachment",
    "aws_vpn_connection": "VPN connection",
    "aws_vpn_gateway": "VPN gateway",
    # Google Cloud
    "google_container_cluster": "GKE cluster",
    "google_container_node_pool": "GKE node pool",
    "google_compute_instance": "VM instance",
    "google_compute_instance_group_manager": "Instance group",
    "google_compute_region_instance_group_manager": "Instance group",
    "google_compute_address": "Static IP",
    "google_compute_global_address": "Static IP",
    "google_compute_forwarding_rule": "Forwarding rule",
    "google_compute_global_forwarding_rule": "Forwarding rule",
    "google_compute_backend_service": "Backend service",
    "google_compute_url_map": "URL map",
    "google_compute_target_http_proxy": "Target proxy",
    "google_compute_target_https_proxy": "Target proxy",
    "google_compute_ssl_certificate": "Certificate",
    "google_compute_managed_ssl_certificate": "Certificate",
    "google_compute_network": "VPC network",
    "google_compute_subnetwork": "Subnetwork",
    "google_compute_router_nat": "Cloud NAT",
    "google_cloud_run_service": "Cloud Run service",
    "google_cloud_run_v2_service": "Cloud Run service",
    "google_cloudfunctions_function": "Cloud Function",
    "google_cloudfunctions2_function": "Cloud Function",
    "google_dns_managed_zone": "DNS zone",
    # Azure
    "azurerm_kubernetes_cluster": "AKS cluster",
    "azurerm_kubernetes_cluster_node_pool": "AKS node pool",
    "azurerm_linux_virtual_machine": "Virtual machine",
    "azurerm_windows_virtual_machine": "Virtual machine",
    "azurerm_virtual_machine": "Virtual machine",
    "azurerm_linux_virtual_machine_scale_set": "Scale set",
    "azurerm_windows_virtual_machine_scale_set": "Scale set",
    "azurerm_orchestrated_virtual_machine_scale_set": "Scale set",
    "azurerm_public_ip": "Public IP",
    "azurerm_lb": "Load balancer",
    "azurerm_application_gateway": "Application gateway",
    "azurerm_frontdoor": "Front Door",
    "azurerm_cdn_frontdoor_profile": "Front Door profile",
    "azurerm_cdn_frontdoor_endpoint": "Front Door endpoint",
    "azurerm_api_management": "API Management",
    "azurerm_app_service": "App Service",
    "azurerm_linux_web_app": "Web app",
    "azurerm_windows_web_app": "Web app",
    "azurerm_linux_function_app": "Function app",
    "azurerm_windows_function_app": "Function app",
    "azurerm_function_app": "Function app",
    "azurerm_container_app": "Container app",
    "azurerm_virtual_network": "Virtual network",
    "azurerm_subnet": "Subnet",
    "azurerm_nat_gateway": "NAT gateway",
    "azurerm_firewall": "Firewall",
    "azurerm_virtual_network_gateway": "VPN gateway",
    "azurerm_dns_zone": "DNS zone",
    "azurerm_private_dns_zone": "Private DNS zone",
    # Oracle Cloud (OCI)
    "oci_core_instance": "Compute instance",
    "oci_containerengine_cluster": "OKE cluster",
    "oci_containerengine_node_pool": "OKE node pool",
    "oci_load_balancer_load_balancer": "Load balancer",
    "oci_network_load_balancer_network_load_balancer": "Network load balancer",
    "oci_core_public_ip": "Public IP",
    "oci_core_vcn": "VCN",
    "oci_core_subnet": "Subnet",
    "oci_core_nat_gateway": "NAT gateway",
    "oci_core_internet_gateway": "Internet gateway",
    "oci_core_drg": "Dynamic routing gateway",
    "oci_dns_zone": "DNS zone",
    # Alibaba Cloud
    "alicloud_instance": "ECS instance",
    "alicloud_cs_managed_kubernetes": "ACK cluster",
    "alicloud_cs_kubernetes_node_pool": "ACK node pool",
    "alicloud_slb_load_balancer": "Load balancer",
    "alicloud_alb_load_balancer": "Load balancer",
    "alicloud_nlb_load_balancer": "Load balancer",
    "alicloud_eip_address": "Elastic IP",
    "alicloud_vpc": "VPC",
    "alicloud_vswitch": "vSwitch",
    "alicloud_nat_gateway": "NAT gateway",
    "alicloud_alidns_domain": "DNS domain",
    # Cloudflare
    "cloudflare_zone": "Zone",
    "cloudflare_load_balancer": "Load balancer",
    "cloudflare_load_balancer_pool": "Load balancer pool",
    "cloudflare_worker_route": "Worker route",
    "cloudflare_workers_route": "Worker route",
    "cloudflare_worker_script": "Worker",
    "cloudflare_workers_script": "Worker",
    "cloudflare_tunnel": "Tunnel",
    "cloudflare_zero_trust_tunnel_cloudflared": "Tunnel",
    "cloudflare_spectrum_application": "Spectrum application",
    # Kubernetes provider
    "kubernetes_deployment": "Deployment",
    "kubernetes_deployment_v1": "Deployment",
    "kubernetes_stateful_set": "StatefulSet",
    "kubernetes_stateful_set_v1": "StatefulSet",
    "kubernetes_daemonset": "DaemonSet",
    "kubernetes_daemon_set_v1": "DaemonSet",
    "kubernetes_service": "Service",
    "kubernetes_service_v1": "Service",
    "kubernetes_ingress": "Ingress",
    "kubernetes_ingress_v1": "Ingress",
}

# DNS records (TF003): deleting one makes a name stop resolving.
DNS_RECORDS: frozenset[str] = frozenset({
    "aws_route53_record",
    "google_dns_record_set",
    "cloudflare_record",
    "cloudflare_dns_record",
    "oci_dns_rrset",
    "oci_dns_record",
    "alicloud_alidns_record",
    "alicloud_dns_record",
})


def is_dns_record(rtype: str) -> bool:
    if rtype in DNS_RECORDS:
        return True
    # azurerm_dns_a_record, azurerm_dns_cname_record, azurerm_private_dns_a_record, ...
    return rtype.startswith(("azurerm_dns_", "azurerm_private_dns_")) and rtype.endswith("_record")


# Resources that are meant to be replaced or removed freely; generic findings (TF004) skip them.
INERT: frozenset[str] = frozenset({
    "null_resource",
    "terraform_data",
    "time_sleep",
    "local_file",
    "local_sensitive_file",
    "aws_api_gateway_deployment",  # replaced on every API change by design
})
