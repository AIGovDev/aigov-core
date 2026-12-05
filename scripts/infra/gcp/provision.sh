#!/usr/bin/env bash
# Provision the smallest independent validation topology for T12 and T13. DRY RUN by default.
# Nothing is created unless CONFIRM_PROVISION=yes-create-billable-resources is set. Requires gcloud and owner approval.
set -euo pipefail
PROJECT="${PROJECT:-aigov-487418}"
REGION="${REGION:-us-central1}"
ZONE="${ZONE:-us-central1-a}"
PREFIX="aigov-val"
NET="${PREFIX}-net"; SUBNET="${PREFIX}-subnet"; RANGE="10.50.0.0/24"
run() { if [ "${CONFIRM_PROVISION:-}" = "yes-create-billable-resources" ]; then "$@"; else echo "[dry-run] $*"; fi; }

run gcloud services enable compute.googleapis.com servicenetworking.googleapis.com sqladmin.googleapis.com iap.googleapis.com --project "$PROJECT"
run gcloud compute networks create "$NET" --subnet-mode=custom --project "$PROJECT"
run gcloud compute networks subnets create "$SUBNET" --network "$NET" --range "$RANGE" --region "$REGION" --enable-private-ip-google-access --project "$PROJECT"
# Only IAP SSH from Google's IAP range, and internal traffic within the subnet. Nothing from the internet to the database.
run gcloud compute firewall-rules create "${PREFIX}-iap-ssh" --network "$NET" --allow tcp:22 --source-ranges 35.235.240.0/20 --project "$PROJECT"
run gcloud compute firewall-rules create "${PREFIX}-internal" --network "$NET" --allow tcp:2379,tcp:2380,tcp:8443 --source-ranges "$RANGE" --project "$PROJECT"
# Three hosts: core-a is also the T12 runner; core-b is the second Core host; etcd-c is the quorum tie-breaker.
run gcloud compute instances create "${PREFIX}-core-a" --zone "$ZONE" --machine-type e2-standard-4 --subnet "$SUBNET" --no-address --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 80GB --boot-disk-type pd-balanced --labels purpose=aigov-validation,owner=owner --project "$PROJECT"
run gcloud compute instances create "${PREFIX}-core-b" --zone "$ZONE" --machine-type e2-medium --subnet "$SUBNET" --no-address --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 30GB --boot-disk-type pd-balanced --labels purpose=aigov-validation,owner=owner --project "$PROJECT"
run gcloud compute instances create "${PREFIX}-etcd-c" --zone "$ZONE" --machine-type e2-small --subnet "$SUBNET" --no-address --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 30GB --boot-disk-type pd-balanced --labels purpose=aigov-validation,owner=owner --project "$PROJECT"
# Managed PostgreSQL 16 on a private IP only; no public IP, no authorized networks, TLS required.
run gcloud compute addresses create "${PREFIX}-psa" --global --purpose VPC_PEERING --prefix-length 24 --network "$NET" --project "$PROJECT"
run gcloud services vpc-peerings connect --service servicenetworking.googleapis.com --ranges "${PREFIX}-psa" --network "$NET" --project "$PROJECT"
run gcloud sql instances create "${PREFIX}-pg" --database-version POSTGRES_16 --tier db-custom-1-3840 --region "$REGION" --network "$NET" --no-assign-ip --require-ssl --storage-size 10 --no-backup --project "$PROJECT"
echo "done (dry-run unless CONFIRM_PROVISION was set)"
