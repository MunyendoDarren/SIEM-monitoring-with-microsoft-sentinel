#!/usr/bin/env bash
# Deploys a minimal Sentinel lab: resource group, Log Analytics workspace, and a Windows VM
# with NO public IP and NO inbound rules. Requires Azure CLI and `az login`.
set -euo pipefail

RG="rg-sentinel-lab"
LOC="eastus"
WS="law-sentinel-lab"
VM="vm-win-lab"
ADMIN="labadmin"

: "${VM_PASSWORD:?Set VM_PASSWORD first, e.g. export VM_PASSWORD='...'}"

echo "Creating resource group..."
az group create -n "$RG" -l "$LOC" -o none

echo "Creating Log Analytics workspace..."
az monitor log-analytics workspace create -g "$RG" -n "$WS" -l "$LOC" -o none

echo "Creating Windows Server 2022 VM (no public IP)..."
az vm create -g "$RG" -n "$VM" \
  --image Win2022Datacenter \
  --size Standard_B2s \
  --admin-username "$ADMIN" \
  --admin-password "$VM_PASSWORD" \
  --public-ip-address "" \
  --nsg-rule NONE \
  --assign-identity \
  -o none

echo
echo "Done. Next: enable Microsoft Sentinel on workspace '$WS' (README Part 2)."
echo "Remember to clean up: az group delete -n $RG --yes --no-wait"
