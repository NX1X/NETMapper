terraform {
  required_version = "~> 1.15"

  required_providers {
    linode = {
      source  = "linode/linode"
      version = "3.14.1"
    }
    helm = {
      source  = "hashicorp/helm"
      version = "2.17.0"
    }
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "2.38.0"
    }
  }
}

provider "linode" {
  token = var.linode_token
}

provider "helm" {
  kubernetes {
    host  = "https://${linode_lke_cluster.main.api_endpoints[0]}"
    token = yamldecode(base64decode(linode_lke_cluster.main.kubeconfig))["users"][0]["user"]["token"]
    cluster_ca_certificate = base64decode(
      yamldecode(base64decode(linode_lke_cluster.main.kubeconfig))["clusters"][0]["cluster"]["certificate-authority-data"]
    )
  }
}

provider "kubernetes" {
  host  = "https://${linode_lke_cluster.main.api_endpoints[0]}"
  token = yamldecode(base64decode(linode_lke_cluster.main.kubeconfig))["users"][0]["user"]["token"]
  cluster_ca_certificate = base64decode(
    yamldecode(base64decode(linode_lke_cluster.main.kubeconfig))["clusters"][0]["cluster"]["certificate-authority-data"]
  )
}
