#!/bin/bash
set -e

echo "1. Starting Zot Registry..."
sudo docker compose up -d zot
sleep 5

echo "2. Syncing required images to Zot..."
IMAGES=(
  "postgres:16-alpine"
  "nginx:alpine"
  "aquasec/trivy:latest"
  "rclone/rclone:latest"
  "python:3.12-slim"
  "rockylinux:9"
  "portainer/portainer-ce:latest"
)

for img in "${IMAGES[@]}"; do
    if [[ "$img" == "aquasec/trivy:latest" ]]; then LOCAL_IMG="trivy:latest";
    elif [[ "$img" == "portainer/portainer-ce:latest" ]]; then LOCAL_IMG="portainer:latest";
    else LOCAL_IMG="$img"; fi

    echo "Pulling and pushing $img to Zot..."
    sudo docker pull "$img"
    sudo docker tag "$img" "127.0.0.1:5001/$LOCAL_IMG"
    sudo docker push "127.0.0.1:5001/$LOCAL_IMG"
done

echo "3. Starting the full stack..."
sudo docker compose up -d --build

echo "4. Running initial Trivy scan..."
sudo docker compose run --rm trivy-scanner

echo "5. Triggering first data collection..."
sleep 5
sudo docker exec -it infra-monitor-collector-1 /collect.sh

echo "======================================================="
echo "🎉 DEPLOYMENT COMPLETE!"
echo "Dashboard: http://$(curl -s ifconfig.me):8080"
echo "Portainer: https://$(curl -s ifconfig.me):9443"
echo "======================================================="
