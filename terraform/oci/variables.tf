variable "tenancy_ocid" {
  description = "OCID of the OCI tenancy. Found in the OCI Console under Administration -> Tenancy Details."
  type        = string
}

variable "compartment_ocid" {
  description = "OCID of the OCI compartment where all resources will be created."
  type        = string
}

variable "region" {
  description = "OCI region identifier (e.g. us-ashburn-1, eu-frankfurt-1)."
  type        = string
  default     = "us-ashburn-1"
}

variable "cluster_name" {
  description = "Name of the OKE (Oracle Container Engine for Kubernetes) cluster."
  type        = string
  default     = "netmapper-oke"
}

variable "app_name" {
  description = "Short application name used as a prefix for resource names and tags."
  type        = string
  default     = "netmapper"
}

variable "node_shape" {
  description = "OCI shape for OKE worker nodes. VM.Standard.E4.Flex supports flexible OCPU/memory configuration."
  type        = string
  default     = "VM.Standard.E4.Flex"
}

variable "node_ocpus" {
  description = "Number of OCPUs per worker node (Flex shapes only)."
  type        = number
  default     = 1
}

variable "node_memory_gb" {
  description = "Memory in GB per worker node (Flex shapes only)."
  type        = number
  default     = 16
}

variable "node_count" {
  description = "Number of worker nodes in the OKE node pool."
  type        = number
  default     = 2
}

variable "postgres_shape" {
  description = "Shape of the OCI Database with PostgreSQL DB system (a flexible shape). List the shapes in your region with: oci psql shape-summary list-shapes --compartment-id <ocid>"
  type        = string
  default     = "PostgreSQL.VM.Standard.E5.Flex"
}

variable "postgres_ocpus" {
  description = "OCPUs for the PostgreSQL DB system instance (flexible shapes)."
  type        = number
  default     = 2
}

variable "postgres_memory_gb" {
  description = "Memory in GB for the PostgreSQL DB system instance (flexible shapes)."
  type        = number
  default     = 32
}

variable "postgres_private_ip" {
  description = "Private IP for the PostgreSQL primary endpoint. Must be a free address in the private subnet (10.0.2.0/24). The backend DATABASE_URL uses it."
  type        = string
  default     = "10.0.2.10"
}

variable "postgres_admin_username" {
  description = "Admin user name for the PostgreSQL DB system. Used only for the one-time bootstrap in README.md. NETMapper connects as the roles netmapper_app (runtime) and netmapper_owner (migrations), never as this user."
  type        = string
  default     = "netmapper"
}

variable "postgres_admin_password" {
  description = "Admin password for the PostgreSQL DB system. Must meet the OCI password rules (upper, lower, digit and special character). URL-encode it when you put it in DATABASE_URL."
  type        = string
  sensitive   = true
}
