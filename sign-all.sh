#!/bin/bash
set -e

# Configuration
REGISTRY="127.0.0.1:5001"
COSIGN_KEY="cosign.key"

echo ">>> Fetching all repositories from Zot..."
REPOS=$(curl -s "http://$REGISTRY/v2/_catalog" | jq -r '.repositories[]')

if [ -z "$REPOS" ]; then
    echo "No repositories found."
    exit 0
fi

for repo in $REPOS; do
    echo "=================================================="
    echo "Processing Repository: $repo"
    
    # Fetch tags for the repository
    TAGS=$(curl -s "http://$REGISTRY/v2/$repo/tags/list" | jq -r '.tags[]')
    
    if [ -z "$TAGS" ]; then
        echo "  -> No tags found, skipping."
        continue
    fi

    for tag in $TAGS; do
        IMAGE_REF="$REGISTRY/$repo:$tag"
        echo "  -> Resolving digest for $IMAGE_REF..."
        
        # Get Digest
        DIGEST=$(curl -sI -H "Accept: application/vnd.docker.distribution.manifest.v2+json" "http://$REGISTRY/v2/$repo/manifests/$tag" | grep -i "Docker-Content-Digest" | awk '{print $2}' | tr -d '\r')
        
        if [ -z "$DIGEST" ]; then
            echo "     [!] Failed to resolve digest."
            continue
        fi

        DIGEST_REF="$REGISTRY/$repo@$DIGEST"
        echo "     Signing: $DIGEST_REF"
        
        # Sign the image
        cosign sign --allow-http-registry --key "$COSIGN_KEY" "$DIGEST_REF" --yes
        
        if [ $? -eq 0 ]; then
            echo "     [✅] Signed successfully."
        else
            echo "     [❌] Signing failed."
        fi
    done
done

echo ">>> All images processed."
