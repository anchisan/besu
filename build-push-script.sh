#!/bin/bash

set -e

# ===== CONFIG =====
DOCKERHUB_USER=""
IMAGE_NAME=""
VERSION=${1:-"latest"}
PLATFORM="linux/amd64"

FULL_IMAGE_NAME="${DOCKERHUB_USER}/${IMAGE_NAME}:${VERSION}"

echo "=========================================="
echo "Building Docker Image: ${FULL_IMAGE_NAME}"
echo "=========================================="

# Build image
docker build \
  --platform ${PLATFORM} \
  -t ${FULL_IMAGE_NAME} \
  .

echo "Build complete."

# Optional: tag latest
if [ "$2" == "latest" ]; then
  docker tag ${FULL_IMAGE_NAME} ${DOCKERHUB_USER}/${IMAGE_NAME}:latest
  docker push ${DOCKERHUB_USER}/${IMAGE_NAME}:latest
fi

# Push version tag
echo "Pushing ${FULL_IMAGE_NAME} ..."
docker push ${FULL_IMAGE_NAME}

echo "=========================================="
echo "Successfully pushed:"
echo "  ${FULL_IMAGE_NAME}"
echo "=========================================="