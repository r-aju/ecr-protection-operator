#!/usr/bin/env python3
"""
ECR Protection Kubernetes Operator
Automatically protects ECR images used in EKS deployments
"""

import os
import sys
import time
import json
import logging
import re
import threading
from datetime import datetime, timezone, timedelta
from typing import Set, Dict, Any

import boto3
from botocore.exceptions import ClientError
from kubernetes import client, config, watch
from kubernetes.client.rest import ApiException

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('ecr-protection-operator')

# Add startup logging
logger.info("=== ECR Protection Operator Starting ===")
logger.info(f"Python version: {sys.version}")
logger.info(f"Current working directory: {os.getcwd()}")

class ECRProtectionOperator:
    def __init__(self):
        """Initialize the ECR Protection Operator"""
        logger.info("Initializing ECR Protection Operator...")
        
        # Load Kubernetes configuration
        try:
            # Try in-cluster config first (when running as pod)
            config.load_incluster_config()
            logger.info("Loaded in-cluster Kubernetes configuration")
        except Exception as e:
            logger.warning(f"Failed to load in-cluster config: {e}")
            try:
                # Fallback to local config (for development)
                config.load_kube_config()
                logger.info("Loaded local Kubernetes configuration")
            except Exception as e2:
                logger.error(f"Failed to load any Kubernetes configuration: {e2}")
                raise
        
        # Initialize Kubernetes API clients
        try:
            self.apps_v1 = client.AppsV1Api()
            self.core_v1 = client.CoreV1Api()
            logger.info("Successfully initialized Kubernetes API clients")
        except Exception as e:
            logger.error(f"Failed to initialize Kubernetes API clients: {e}")
            raise
        
        # Configuration from environment variables
        self.ecr_account_role = os.getenv('ECR_CROSS_ACCOUNT_ROLE')
        self.aws_region = os.getenv('AWS_REGION', 'ap-south-1')
        self.excluded_namespaces = set(os.getenv('EXCLUDED_NAMESPACES', 'kube-system,kube-public,kube-node-lease').split(','))
        
        # CLUSTER_ID is now required - no backward compatibility
        self.cluster_id = os.getenv('CLUSTER_ID')
        if not self.cluster_id:
            logger.error("CLUSTER_ID environment variable is required!")
            raise ValueError("CLUSTER_ID environment variable must be set for multi-cluster operation")
        
        # Simple deployment name filtering
        included_deployments_str = os.getenv('INCLUDED_DEPLOYMENTS', '')
        self.included_deployments = set(included_deployments_str.split(',')) if included_deployments_str else None
        
        self.test_mode = os.getenv('TEST_MODE', 'false').lower() == 'true'
        
        logger.info(f"Configuration loaded:")
        logger.info(f"  AWS Region: {self.aws_region}")
        logger.info(f"  ECR Cross-account role: {self.ecr_account_role}")
        logger.info(f"  Cluster ID: {self.cluster_id}")
        logger.info(f"  Excluded namespaces: {self.excluded_namespaces}")
        logger.info(f"  Included deployments: {self.included_deployments}")
        logger.info(f"  Test mode: {self.test_mode}")
        
        # Initialize credentials management
        self.credentials_lock = threading.Lock()
        self.credentials = None
        self.credentials_expiry = None
        self.ecr_client = None
        
        # Initialize ECR client
        try:
            self.refresh_ecr_client()
            logger.info("Successfully initialized ECR client")
        except Exception as e:
            logger.error(f"Failed to initialize ECR client: {e}")
            raise
        
        # Track protected images to avoid duplicate work
        self.protected_images = set()
        
        logger.info("ECR Protection Operator initialization completed successfully")
    
    def refresh_ecr_client(self):
        """Refresh ECR client with new credentials if needed"""
        with self.credentials_lock:
            now = datetime.now(timezone.utc)
            
            # Check if we need to refresh credentials (refresh 15 minutes before expiry for cross-account roles)
            refresh_buffer = timedelta(minutes=15)
            if (self.credentials_expiry is None or 
                now >= (self.credentials_expiry - refresh_buffer)):
                
                logger.info("Refreshing ECR credentials...")
                
                if self.ecr_account_role:
                    max_attempts = 3
                    for attempt in range(max_attempts):
                        try:
                            logger.info(f"Assuming cross-account role (attempt {attempt + 1}/{max_attempts}): {self.ecr_account_role}")
                            
                            # Assume cross-account role with longer session duration
                            sts_client = boto3.client('sts', region_name=self.aws_region)
                            assumed_role = sts_client.assume_role(
                                RoleArn=self.ecr_account_role,
                                RoleSessionName='ECRProtectionOperator',
                                ExternalId='ecr-protection-lambda',
                                DurationSeconds=3600  # 1 hour session duration
                            )
                            
                            self.credentials = assumed_role['Credentials']
                            self.credentials_expiry = self.credentials['Expiration']
                            
                            self.ecr_client = boto3.client(
                                'ecr',
                                region_name=self.aws_region,
                                aws_access_key_id=self.credentials['AccessKeyId'],
                                aws_secret_access_key=self.credentials['SecretAccessKey'],
                                aws_session_token=self.credentials['SessionToken']
                            )
                            logger.info(f"Successfully refreshed cross-account ECR role. Expires at: {self.credentials_expiry}")
                            break
                            
                        except ClientError as e:
                            error_code = e.response.get('Error', {}).get('Code', '')
                            if error_code in ['AccessDenied', 'InvalidUserID.NotFound']:
                                logger.error(f"Cross-account role assumption failed with permanent error: {e}")
                                raise
                            else:
                                logger.warning(f"Cross-account role assumption failed (attempt {attempt + 1}/{max_attempts}): {e}")
                                if attempt == max_attempts - 1:
                                    logger.error(f"Failed to assume cross-account role after {max_attempts} attempts")
                                    raise
                                time.sleep(2 ** attempt)  # Exponential backoff
                        except Exception as e:
                            logger.warning(f"Unexpected error assuming cross-account role (attempt {attempt + 1}/{max_attempts}): {e}")
                            if attempt == max_attempts - 1:
                                logger.error(f"Failed to assume cross-account role after {max_attempts} attempts")
                                raise
                            time.sleep(2 ** attempt)  # Exponential backoff
                else:
                    # Same-account access
                    logger.info("Using same-account ECR access")
                    self.ecr_client = boto3.client('ecr', region_name=self.aws_region)
                    # Set a far future expiry for same-account access
                    self.credentials_expiry = now + timedelta(hours=24)
    
    def force_credential_refresh(self):
        """Force immediate credential refresh"""
        with self.credentials_lock:
            self.credentials_expiry = None
        self.refresh_ecr_client()
    
    def get_ecr_client(self):
        """Get ECR client, refreshing credentials if needed"""
        self.refresh_ecr_client()
        return self.ecr_client
    
    def execute_with_retry(self, operation_func, *args, **kwargs):
        """Execute an ECR operation with automatic retry on credential expiration"""
        max_retries = 3
        retry_count = 0
        
        while retry_count < max_retries:
            try:
                ecr_client = self.get_ecr_client()
                return operation_func(ecr_client, *args, **kwargs)
            except ClientError as e:
                error_code = e.response.get('Error', {}).get('Code', '')
                if error_code in ['ExpiredTokenException', 'InvalidTokenException', 'TokenRefreshRequired', 'UnauthorizedOperation']:
                    retry_count += 1
                    logger.warning(f"Credential error '{error_code}' (attempt {retry_count}/{max_retries}), forcing credential refresh...")
                    
                    # Force immediate credential refresh
                    try:
                        self.force_credential_refresh()
                        logger.info("Credential refresh successful, retrying operation...")
                    except Exception as refresh_error:
                        logger.error(f"Failed to refresh credentials: {refresh_error}")
                        if retry_count >= max_retries:
                            raise
                    
                    if retry_count < max_retries:
                        time.sleep(2)  # Longer pause after credential refresh
                        continue
                    else:
                        logger.error(f"Failed to complete operation after {max_retries} attempts with credential refresh")
                        raise
                else:
                    # Non-credential related error, don't retry
                    logger.error(f"Non-credential AWS error: {error_code} - {e}")
                    raise
            except Exception as e:
                # Non-AWS error, don't retry
                logger.error(f"Non-AWS error during operation: {e}")
                raise
        
        raise Exception(f"Max retries ({max_retries}) exceeded")

    def should_process_namespace(self, namespace: str) -> bool:
        """Check if namespace should be processed"""
        if namespace in self.excluded_namespaces:
            return False
        
        return True
    
    def should_process_deployment(self, deployment_name: str, namespace: str) -> bool:
        """Check if deployment should be processed"""
        # Always skip excluded namespaces
        if namespace in self.excluded_namespaces:
            logger.info(f"Skipping deployment {deployment_name} in namespace {namespace} - excluded namespace")
            return False
        
        # If not in test mode, process everything (except excluded namespaces)
        if not self.test_mode:
            return True
        
        # In test mode, only process deployments in the included list
        if self.included_deployments:
            if deployment_name in self.included_deployments:
                logger.info(f"Processing deployment {deployment_name} in namespace {namespace} - in included list")
                return True
            else:
                logger.info(f"Skipping deployment {deployment_name} in namespace {namespace} - not in included deployments")
                return False
        
        # If no included deployments specified in test mode, process nothing
        logger.info(f"Skipping deployment {deployment_name} in namespace {namespace} - test mode with no included deployments")
        return False

    def extract_ecr_images(self, workload: Dict[str, Any]) -> Set[str]:
        """Extract ECR images from workload specification (Deployment, DaemonSet, StatefulSet)"""
        images = set()
        
        try:
            # All three workload types have similar structure: spec.template.spec.containers
            # Deployment: spec.template.spec.containers
            # DaemonSet: spec.template.spec.containers  
            # StatefulSet: spec.template.spec.containers
            containers = workload.get('spec', {}).get('template', {}).get('spec', {}).get('containers', [])
            
            # Extract from regular containers
            for container in containers:
                image = container.get('image', '')
                if self.is_ecr_image(image):
                    images.add(image)
            
            # Extract from init containers
            init_containers = workload.get('spec', {}).get('template', {}).get('spec', {}).get('initContainers', [])
            for container in init_containers:
                image = container.get('image', '')
                if self.is_ecr_image(image):
                    images.add(image)
                    
        except Exception as e:
            workload_type = workload.get('kind', 'Unknown')
            workload_name = workload.get('metadata', {}).get('name', 'Unknown')
            logger.error(f"Error extracting images from {workload_type} {workload_name}: {e}")
            
        return images
    
    def is_ecr_image(self, image: str) -> bool:
        """Check if image is from ECR by trying to access it in ECR"""
        # First check for full ECR URI format (definitive)
        if '.amazonaws.com/' in image and 'dkr.ecr.' in image:
            return True
        
        # For other formats, try to access the image in ECR
        try:
            # Extract repository and tag from image
            if ':' in image:
                repository, tag = image.rsplit(':', 1)
            elif '@' in image:
                repository, digest_part = image.rsplit('@', 1)
                tag = None  # Will use digest for lookup
            else:
                repository = image
                tag = 'latest'
            
            # Try to describe the image in ECR
            def check_image_in_ecr(ecr_client, repository, tag):
                if tag and not tag.startswith('sha256'):
                    # Use tag
                    response = ecr_client.describe_images(
                        repositoryName=repository,
                        imageIds=[{'imageTag': tag}]
                    )
                else:
                    # Use digest if available, or try latest
                    if tag and tag.startswith('sha256'):
                        response = ecr_client.describe_images(
                            repositoryName=repository,
                            imageIds=[{'imageDigest': tag}]
                        )
                    else:
                        response = ecr_client.describe_images(
                            repositoryName=repository,
                            imageIds=[{'imageTag': 'latest'}]
                        )
                return len(response.get('imageDetails', [])) > 0
            
            # Try to access the image in ECR
            exists_in_ecr = self.execute_with_retry(check_image_in_ecr, repository, tag)
            
            if exists_in_ecr:
                logger.debug(f"Confirmed image exists in ECR: {image}")
                return True
            else:
                logger.debug(f"Image not found in ECR: {image}")
                return False
                
        except ClientError as e:
            error_code = e.response.get('Error', {}).get('Code', '')
            if error_code in ['RepositoryNotFoundException', 'ImageNotFoundException']:
                # Image definitely not in ECR
                logger.debug(f"Image not in ECR (not found): {image}")
                return False
            elif error_code in ['AccessDenied', 'UnauthorizedOperation']:
                # We don't have permission, but image IS in ECR
                logger.info(f"Image exists in ECR but access denied: {image}")
                return True  # It's an ECR image, we just can't access it
            else:
                # Other error - assume not ECR to be safe
                logger.warning(f"Error checking ECR for {image}: {e}")
                return False
        except Exception as e:
            logger.warning(f"Unexpected error checking ECR for {image}: {e}")
            return False
    
    def parse_ecr_image_uri(self, image_uri: str) -> Dict[str, str]:
        """Parse ECR image URI to extract components - supports both full URIs and short repository names"""
        try:
            # Handle full ECR URI format first
            if '.amazonaws.com/' in image_uri and 'dkr.ecr.' in image_uri:
                # ECR URI formats:
                # Tag format: account.dkr.ecr.region.amazonaws.com/repository:tag
                # Digest format: account.dkr.ecr.region.amazonaws.com/repository@sha256:digest
                
                # First try tag format
                tag_pattern = r'(\d+)\.dkr\.ecr\.([^.]+)\.amazonaws\.com/([^:@]+):(.+)'
                match = re.match(tag_pattern, image_uri)
                
                if match:
                    return {
                        'account': match.group(1),
                        'region': match.group(2),
                        'repository': match.group(3),
                        'tag': match.group(4)
                    }
                
                # Then try digest format - accept digests of any reasonable length (at least 12 chars)
                digest_pattern = r'(\d+)\.dkr\.ecr\.([^.]+)\.amazonaws\.com/([^:@]+)@sha256:([a-f0-9]{12,})'
                match = re.match(digest_pattern, image_uri)
                
                if match:
                    # For digest-based images, use the digest as the "tag" for protection purposes
                    digest = match.group(4)
                    return {
                        'account': match.group(1),
                        'region': match.group(2),
                        'repository': match.group(3),
                        'tag': f"sha256-{digest[:12]}"  # Use first 12 chars of digest as tag
                    }
            
            # Handle short repository name format (e.g., "quay/prometheus/node-exporter:latest")
            else:
                # Extract repository and tag from short format
                if ':' in image_uri:
                    repository, tag = image_uri.rsplit(':', 1)
                elif '@' in image_uri:
                    repository, digest_part = image_uri.rsplit('@', 1)
                    if digest_part.startswith('sha256:'):
                        digest = digest_part[7:]  # Remove 'sha256:' prefix
                        tag = f"sha256-{digest[:12]}"
                    else:
                        tag = digest_part
                else:
                    repository = image_uri
                    tag = "latest"
                
                # Return repository info - ECR existence will be verified by is_ecr_image()
                return {
                    'account': 'current',  # Will be resolved by ECR client context
                    'region': self.aws_region,
                    'repository': repository,
                    'tag': tag
                }
                    
            logger.warning(f"Could not parse ECR image URI format: {image_uri}")
            return None
            
        except Exception as e:
            logger.error(f"Failed to parse ECR URI {image_uri}: {e}")
            
        return None
    
    def process_workload(self, workload: Dict[str, Any], action: str = "ADDED", workload_type: str = "Deployment"):
        """Process a workload (Deployment, DaemonSet, StatefulSet) and protect its ECR images"""
        try:
            workload_name = workload['metadata']['name']
            namespace = workload['metadata']['namespace']
            
            if not self.should_process_deployment(workload_name, namespace):
                return
            
            logger.info(f"{action}: Processing {workload_type} {workload_name} in namespace {namespace}")
            
            # Extract ECR images
            ecr_images = self.extract_ecr_images(workload)
            
            if not ecr_images:
                logger.debug(f"No ECR images found in {workload_type} {workload_name}")
                return
            
            # Protect each image (with per-image cleanup)
            protected_count = 0
            for image_uri in ecr_images:
                if self.protect_image(image_uri, workload_name):
                    protected_count += 1
                    self.protected_images.add(image_uri)
            
            logger.info(f"Protected {protected_count} images for {workload_type} {workload_name}")
            
        except Exception as e:
            logger.error(f"Error processing {workload_type}: {e}")
    
    def process_deployment(self, deployment: Dict[str, Any], action: str = "ADDED"):
        """Legacy method for backward compatibility"""
        self.process_workload(deployment, action, "Deployment")
    
    def protect_image(self, image_uri: str, deployment_name: str) -> bool:
        """Protect an ECR image by adding protection tag"""
        try:
            repo_info = self.parse_ecr_image_uri(image_uri)
            if not repo_info:
                logger.warning(f"Could not parse image URI: {image_uri}")
                return False

            repository_name = repo_info['repository']
            image_tag = repo_info['tag']
            
            # Create cluster-aware protection tag
            protection_tag = f"eks-active-{self.cluster_id}-{deployment_name}-{image_tag}"
            
            # STEP 1: Clean up existing active tags for this deployment in this repository
            self.cleanup_existing_active_tags(repository_name, deployment_name, image_tag)
            
            # STEP 2: Check if protection tag already exists
            def check_existing_tag(ecr_client, repository_name, protection_tag):
                try:
                    existing_images = ecr_client.describe_images(
                        repositoryName=repository_name,
                        imageIds=[{'imageTag': protection_tag}]
                    )
                    return existing_images.get('imageDetails', [])
                except ecr_client.exceptions.ImageNotFoundException:
                    return []
            
            existing_images = self.execute_with_retry(check_existing_tag, repository_name, protection_tag)
            if existing_images:
                logger.info(f"Protection tag {protection_tag} already exists for image {image_uri}")
                return False
            
            # STEP 3: Get image manifest and apply protection tag
            def get_image_manifest(ecr_client, repository_name, image_tag):
                response = ecr_client.batch_get_image(
                    repositoryName=repository_name,
                    imageIds=[{'imageTag': image_tag}]
                )
                return response
            
            response = self.execute_with_retry(get_image_manifest, repository_name, image_tag)
            
            if not response.get('images'):
                logger.warning(f"Image not found in ECR: {image_uri}")
                return False
            
            image_manifest = response['images'][0]['imageManifest']
            
            def put_protection_tag(ecr_client, repository_name, image_manifest, protection_tag):
                ecr_client.put_image(
                    repositoryName=repository_name,
                    imageManifest=image_manifest,
                    imageTag=protection_tag
                )
            
            self.execute_with_retry(put_protection_tag, repository_name, image_manifest, protection_tag)
            
            logger.info(f"Protected image: {image_uri} with tag: {protection_tag}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to protect image {image_uri}: {e}")
            return False
    
    def cleanup_existing_active_tags(self, repository_name: str, deployment_name: str, current_image_tag: str):
        """Clean up existing active tags for this deployment in this repository"""
        try:
            logger.info(f"Cleaning up existing active tags for deployment {deployment_name} in repository: {repository_name} (current image: {current_image_tag})")
            
            # Get all images in this repository
            def get_all_images(ecr_client, repository_name):
                return ecr_client.describe_images(repositoryName=repository_name)
            
            images = self.execute_with_retry(get_all_images, repository_name)
            
            # Check if there's already an inactive tag for current image - reactivate it if found
            current_inactive_tag = f"eks-inactive-{self.cluster_id}-{deployment_name}-{current_image_tag}"
            current_active_tag = f"eks-active-{self.cluster_id}-{deployment_name}-{current_image_tag}"
            
            for image in images['imageDetails']:
                image_tags = image.get('imageTags', [])
                has_inactive = current_inactive_tag in image_tags
                has_active = current_active_tag in image_tags
                
                if has_inactive:
                    logger.info(f"Found existing inactive tag for current image: {current_inactive_tag}")
                    
                    if has_active:
                        # Both active and inactive exist - just remove the inactive tag
                        logger.info(f"Active tag already exists, removing duplicate inactive tag: {current_inactive_tag}")
                        
                        def remove_inactive_tag(ecr_client, repository_name, tag):
                            ecr_client.batch_delete_image(
                                repositoryName=repository_name,
                                imageIds=[{'imageTag': tag}]
                            )
                        
                        try:
                            self.execute_with_retry(remove_inactive_tag, repository_name, current_inactive_tag)
                            logger.info(f"Removed duplicate inactive tag: {current_inactive_tag}")
                        except Exception as e:
                            logger.error(f"Failed to remove duplicate inactive tag {current_inactive_tag}: {e}")
                        
                        return  # Skip the rest of cleanup since we have active tag
                    else:
                        # Only inactive exists - reactivate it
                        logger.info(f"Reactivating inactive tag: {current_inactive_tag}")
                        
                        def reactivate_tag(ecr_client, repository_name, old_tag, new_tag):
                            manifest_response = ecr_client.batch_get_image(
                                repositoryName=repository_name,
                                imageIds=[{'imageTag': old_tag}]
                            )
                            
                            if manifest_response.get('images'):
                                image_manifest = manifest_response['images'][0]['imageManifest']
                                
                                # Add the active tag
                                ecr_client.put_image(
                                    repositoryName=repository_name,
                                    imageManifest=image_manifest,
                                    imageTag=new_tag
                                )
                                
                                # Remove the inactive tag
                                ecr_client.batch_delete_image(
                                    repositoryName=repository_name,
                                    imageIds=[{'imageTag': old_tag}]
                                )
                        
                        try:
                            self.execute_with_retry(reactivate_tag, repository_name, current_inactive_tag, current_active_tag)
                            logger.info(f"Reactivated tag: {current_inactive_tag} -> {current_active_tag}")
                            return  # Skip the rest of cleanup since we reactivated existing tag
                        except Exception as e:
                            logger.error(f"Failed to reactivate tag {current_inactive_tag}: {e}")
                            
                            # If reactivation failed but we have an inactive tag, try to clean it up anyway
                            # This handles cases where the active tag was created but inactive tag deletion failed
                            try:
                                logger.info(f"Attempting to clean up inactive tag after failed reactivation: {current_inactive_tag}")
                                
                                # Check if active tag now exists (put_image might have succeeded)
                                def check_active_exists(ecr_client, repository_name, tag):
                                    try:
                                        ecr_client.describe_images(
                                            repositoryName=repository_name,
                                            imageIds=[{'imageTag': tag}]
                                        )
                                        return True
                                    except ecr_client.exceptions.ImageNotFoundException:
                                        return False
                                
                                if self.execute_with_retry(check_active_exists, repository_name, current_active_tag):
                                    # Active tag exists, safe to remove inactive
                                    logger.info(f"Active tag exists, removing orphaned inactive tag: {current_inactive_tag}")
                                    self.execute_with_retry(remove_inactive_tag, repository_name, current_inactive_tag)
                                    logger.info(f"Cleaned up orphaned inactive tag: {current_inactive_tag}")
                                    return
                                    
                            except Exception as cleanup_error:
                                logger.error(f"Failed to clean up inactive tag after reactivation failure: {cleanup_error}")
            
            # Find and deactivate old active tags for this deployment
            for image in images['imageDetails']:
                image_tags = image.get('imageTags', [])
                
                for tag in image_tags:
                    # Use cluster-aware pattern matching
                    import re
                    pattern = rf"^eks-active-{re.escape(self.cluster_id)}-{re.escape(deployment_name)}-(.+)"
                    match = re.match(pattern, tag)
                    
                    if match:
                        original_image_tag = match.group(1)
                        
                        # Skip if this is the current image tag
                        if original_image_tag == current_image_tag:
                            logger.debug(f"Keeping active tag {tag} - matches current image")
                            continue
                        
                        # This is an old active tag for this deployment, deactivate it
                        inactive_tag = tag.replace("eks-active-", "eks-inactive-")
                        logger.info(f"Deactivating old tag for {self.cluster_id}-{deployment_name}: {tag} -> {inactive_tag}")
                        
                        # Check if inactive tag already exists
                        inactive_exists = any(inactive_tag in img.get('imageTags', []) for img in images['imageDetails'])
                        
                        if inactive_exists:
                            # Just delete the active tag since inactive already exists
                            def delete_active_tag(ecr_client, repository_name, tag):
                                ecr_client.batch_delete_image(
                                    repositoryName=repository_name,
                                    imageIds=[{'imageTag': tag}]
                                )
                            
                            try:
                                self.execute_with_retry(delete_active_tag, repository_name, tag)
                                logger.info(f"Removed duplicate active tag: {tag}")
                            except Exception as e:
                                logger.error(f"Failed to remove duplicate active tag {tag}: {e}")
                        else:
                            # Normal case: rename active to inactive
                            def rename_tag(ecr_client, repository_name, old_tag, new_tag):
                                # Get manifest first
                                manifest_response = ecr_client.batch_get_image(
                                    repositoryName=repository_name,
                                    imageIds=[{'imageTag': old_tag}]
                                )
                                
                                if not manifest_response.get('images'):
                                    logger.warning(f"Could not get manifest for {old_tag}")
                                    return
                                    
                                image_manifest = manifest_response['images'][0]['imageManifest']
                                
                                # Add inactive tag
                                ecr_client.put_image(
                                    repositoryName=repository_name,
                                    imageManifest=image_manifest,
                                    imageTag=new_tag
                                )
                                
                                # Remove active tag
                                ecr_client.batch_delete_image(
                                    repositoryName=repository_name,
                                    imageIds=[{'imageTag': old_tag}]
                                )
                            
                            try:
                                self.execute_with_retry(rename_tag, repository_name, tag, inactive_tag)
                                logger.info(f"Successfully deactivated: {tag} -> {inactive_tag}")
                            except Exception as e:
                                logger.error(f"Failed to rename tag {tag} to {inactive_tag}: {e}")
                            
        except Exception as e:
            logger.error(f"Failed to cleanup existing active tags for {deployment_name}: {e}")
    
    def cleanup_duplicate_tags(self):
        """Clean up cases where both active and inactive tags exist for the same deployment/image"""
        logger.info("Starting cleanup of duplicate active/inactive tags")
        
        try:
            # Get all repositories and check for duplicate tags
            def get_repositories(ecr_client):
                return ecr_client.describe_repositories()
            
            repositories = self.execute_with_retry(get_repositories)
            
            for repo in repositories['repositories']:
                repository_name = repo['repositoryName']
                
                try:
                    # Get all images in this repository
                    def get_all_images(ecr_client, repository_name):
                        return ecr_client.describe_images(repositoryName=repository_name)
                    
                    images = self.execute_with_retry(get_all_images, repository_name)
                    
                    # Build a map of image digest -> tags
                    image_tag_map = {}
                    for image in images['imageDetails']:
                        digest = image['imageDigest']
                        tags = image.get('imageTags', [])
                        image_tag_map[digest] = tags
                    
                    # Look for images with both active and inactive tags for the same deployment
                    for digest, tags in image_tag_map.items():
                        active_tags = [tag for tag in tags if tag.startswith('eks-active-')]
                        inactive_tags = [tag for tag in tags if tag.startswith('eks-inactive-')]
                        
                        # Check for duplicates
                        for active_tag in active_tags:
                            # Extract deployment and image info
                            if active_tag.startswith('eks-active-'):
                                base_tag = active_tag[11:]  # Remove 'eks-active-'
                                corresponding_inactive = f"eks-inactive-{base_tag}"
                                
                                if corresponding_inactive in inactive_tags:
                                    logger.info(f"Found duplicate tags in {repository_name}: {active_tag} and {corresponding_inactive}")
                                    
                                    # Remove the inactive tag since we have the active one
                                    def remove_duplicate_inactive(ecr_client, repository_name, tag):
                                        ecr_client.batch_delete_image(
                                            repositoryName=repository_name,
                                            imageIds=[{'imageTag': tag}]
                                        )
                                    
                                    try:
                                        self.execute_with_retry(remove_duplicate_inactive, repository_name, corresponding_inactive)
                                        logger.info(f"Removed duplicate inactive tag: {corresponding_inactive} in {repository_name}")
                                    except Exception as e:
                                        logger.error(f"Failed to remove duplicate inactive tag {corresponding_inactive} in {repository_name}: {e}")
                                        
                except Exception as e:
                    logger.error(f"Failed to process repository {repository_name} for duplicate cleanup: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to cleanup duplicate tags: {e}")
    
    def cleanup_old_protection_tags(self):
        """Periodically clean up old protection tags from inactive images"""
        logger.info("Starting cleanup of old protection tags")
        
        try:
            # Get all currently active deployments and their image tags
            active_image_tags = set()
            
            deployments = self.apps_v1.list_deployment_for_all_namespaces()
            for deployment in deployments.items:
                deployment_name = deployment.metadata.name
                namespace = deployment.metadata.namespace
                
                # Only track deployments we're protecting
                if self.should_process_deployment(deployment_name, namespace):
                    ecr_images = self.extract_ecr_images(deployment.to_dict())
                    for image_uri in ecr_images:
                        repo_info = self.parse_ecr_image_uri(image_uri)
                        if repo_info:
                            active_image_tags.add(repo_info['tag'])
            
            logger.info(f"Found {len(active_image_tags)} active image tags: {active_image_tags}")
            
            # Get all repositories and check for old protection tags
            def get_repositories(ecr_client):
                return ecr_client.describe_repositories()
            
            repositories = self.execute_with_retry(get_repositories)
            
            for repo in repositories['repositories']:
                repository_name = repo['repositoryName']
                
                try:
                    # Get all images in this repository
                    def get_all_images(ecr_client, repository_name):
                        return ecr_client.describe_images(repositoryName=repository_name)
                    
                    images = self.execute_with_retry(get_all_images, repository_name)
                    
                    for image in images['imageDetails']:
                        image_tags = image.get('imageTags', [])
                        
                        # Find eks-active-* tags that are no longer active
                        for tag in image_tags:
                            if tag.startswith('eks-active-'):
                                # Extract the original image tag from the protection tag
                                original_tag = tag.replace('eks-active-', '')
                                
                                # If this image tag is not currently active, rename the protection tag
                                if original_tag not in active_image_tags:
                                    new_tag = tag.replace('eks-active-', 'eks-inactive-')
                                    
                                    def rename_inactive_tag(ecr_client, repository_name, old_tag, new_tag):
                                        # Get the image manifest first
                                        manifest_response = ecr_client.batch_get_image(
                                            repositoryName=repository_name,
                                            imageIds=[{'imageTag': old_tag}]
                                        )
                                        
                                        if not manifest_response.get('images'):
                                            logger.warning(f"Could not get manifest for {repository_name}:{old_tag}")
                                            return
                                            
                                        image_manifest = manifest_response['images'][0]['imageManifest']
                                        
                                        # Add the new inactive tag
                                        ecr_client.put_image(
                                            repositoryName=repository_name,
                                            imageManifest=image_manifest,
                                            imageTag=new_tag
                                        )
                                        
                                        # Remove the old active tag
                                        ecr_client.batch_delete_image(
                                            repositoryName=repository_name,
                                            imageIds=[{'imageTag': old_tag}]
                                        )
                                        
                                        logger.info(f"Renamed protection tag: {old_tag} -> {new_tag} in {repository_name}")
                                    
                                    try:
                                        self.execute_with_retry(rename_inactive_tag, repository_name, tag, new_tag)
                                    except Exception as e:
                                        logger.error(f"Failed to rename protection tag {tag} in {repository_name}: {e}")
                        
                except Exception as e:
                    logger.error(f"Failed to process repository {repository_name}: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to cleanup old protection tags: {e}")
    
    def watch_workloads(self):
        """Watch for workload changes (Deployments, DaemonSets, StatefulSets)"""
        logger.info("Starting workload watcher for Deployments, DaemonSets, and StatefulSets")
        
        import threading
        
        def watch_resource_type(workload_type, list_func):
            """Watch a specific resource type"""
            logger.info(f"Starting {workload_type} watcher")
            
            while True:
                try:
                    w = watch.Watch()
                    for event in w.stream(list_func, timeout_seconds=300):  # 5 minute timeout
                        event_type = event['type']
                        workload = event['object']
                        
                        if event_type in ['ADDED', 'MODIFIED']:
                            self.process_workload(workload.to_dict(), event_type, workload_type)
                        elif event_type == 'DELETED':
                            workload_name = workload.metadata.name
                            namespace = workload.metadata.namespace
                            logger.info(f"DELETED: {workload_type} {workload_name} in namespace {namespace}")
                            # Note: We don't remove protection tags immediately on deletion
                            # They'll be cleaned up by the periodic cleanup
                            
                except Exception as e:
                    logger.error(f"Error in {workload_type} watcher: {e}")
                    logger.info(f"Restarting {workload_type} watcher in 10 seconds...")
                    time.sleep(10)
        
        # Start watchers for each workload type in separate threads
        deployment_watcher = threading.Thread(
            target=watch_resource_type,
            args=("Deployment", self.apps_v1.list_deployment_for_all_namespaces),
            daemon=True,
            name="DeploymentWatcher"
        )
        
        daemonset_watcher = threading.Thread(
            target=watch_resource_type,
            args=("DaemonSet", self.apps_v1.list_daemon_set_for_all_namespaces),
            daemon=True,
            name="DaemonSetWatcher"
        )
        
        statefulset_watcher = threading.Thread(
            target=watch_resource_type,
            args=("StatefulSet", self.apps_v1.list_stateful_set_for_all_namespaces),
            daemon=True,
            name="StatefulSetWatcher"
        )
        
        # Start all watchers
        deployment_watcher.start()
        daemonset_watcher.start()
        statefulset_watcher.start()
        
        # Monitor the watcher threads
        try:
            while True:
                # Check if all threads are still alive
                if not deployment_watcher.is_alive():
                    logger.error("Deployment watcher died, restarting operator...")
                    break
                if not daemonset_watcher.is_alive():
                    logger.error("DaemonSet watcher died, restarting operator...")
                    break
                if not statefulset_watcher.is_alive():
                    logger.error("StatefulSet watcher died, restarting operator...")
                    break
                    
                time.sleep(30)  # Check every 30 seconds
                
        except KeyboardInterrupt:
            logger.info("Workload watcher interrupted")
            raise
    
    def watch_deployments(self):
        """Legacy method - redirects to watch_workloads for backward compatibility"""
        self.watch_workloads()
    
    def periodic_cleanup(self):
        """Run periodic cleanup in background"""
        while True:
            time.sleep(3600)  # Run cleanup every hour
            # self.cleanup_old_protection_tags()  # DISABLED - prevent false deactivations
            self.cleanup_duplicate_tags()  # Keep this - safely removes duplicate inactive tags
    
    def periodic_credential_refresh(self):
        """Proactively refresh credentials to prevent expiration"""
        while True:
            try:
                # Sleep for 30 minutes, then check if refresh is needed
                time.sleep(1800)  # 30 minutes
                
                # Check if credentials will expire soon and refresh proactively
                if self.ecr_account_role:
                    with self.credentials_lock:
                        if self.credentials_expiry:
                            now = datetime.now(timezone.utc)
                            time_until_expiry = self.credentials_expiry - now
                            
                            # If credentials expire in less than 20 minutes, refresh now
                            if time_until_expiry < timedelta(minutes=20):
                                logger.info(f"Proactive credential refresh - expires in {time_until_expiry}")
                                self.credentials_expiry = None  # Force refresh
                                
                    # This will trigger a refresh if needed
                    self.get_ecr_client()
                    
            except Exception as e:
                logger.error(f"Error in periodic credential refresh: {e}")
                # Continue the loop even if there's an error
                time.sleep(300)  # Wait 5 minutes before trying again
    
    def scan_existing_workloads(self):
        """Scan and protect images from existing workloads (Deployments, DaemonSets, StatefulSets) on startup"""
        logger.info("Scanning existing workloads...")
        
        try:
            processed_count = 0
            skipped_count = 0
            
            # Scan Deployments
            logger.info("Scanning existing Deployments...")
            deployments = self.apps_v1.list_deployment_for_all_namespaces()
            for deployment in deployments.items:
                workload_name = deployment.metadata.name
                namespace = deployment.metadata.namespace
                
                if self.should_process_deployment(workload_name, namespace):
                    self.process_workload(deployment.to_dict(), "EXISTING", "Deployment")
                    processed_count += 1
                else:
                    skipped_count += 1
            
            # Scan DaemonSets
            logger.info("Scanning existing DaemonSets...")
            daemonsets = self.apps_v1.list_daemon_set_for_all_namespaces()
            for daemonset in daemonsets.items:
                workload_name = daemonset.metadata.name
                namespace = daemonset.metadata.namespace
                
                if self.should_process_deployment(workload_name, namespace):
                    self.process_workload(daemonset.to_dict(), "EXISTING", "DaemonSet")
                    processed_count += 1
                else:
                    skipped_count += 1
            
            # Scan StatefulSets  
            logger.info("Scanning existing StatefulSets...")
            statefulsets = self.apps_v1.list_stateful_set_for_all_namespaces()
            for statefulset in statefulsets.items:
                workload_name = statefulset.metadata.name
                namespace = statefulset.metadata.namespace
                
                if self.should_process_deployment(workload_name, namespace):
                    self.process_workload(statefulset.to_dict(), "EXISTING", "StatefulSet")
                    processed_count += 1
                else:
                    skipped_count += 1
            
            logger.info(f"Completed initial scan: processed {processed_count} workloads, skipped {skipped_count} workloads")
            
        except Exception as e:
            logger.error(f"Error during initial scan: {e}")
    
    def scan_existing_deployments(self):
        """Legacy method - redirects to scan_existing_workloads for backward compatibility"""
        self.scan_existing_workloads()
    
    def run(self):
        """Main operator loop"""
        logger.info("Starting ECR Protection Operator")
        
        # Initial scan of existing workloads (Deployments, DaemonSets, StatefulSets)
        self.scan_existing_workloads()
        
        # Start periodic cleanup in background
        cleanup_thread = threading.Thread(target=self.periodic_cleanup, daemon=True)
        cleanup_thread.start()

        # Start proactive credential refresh in background
        credential_refresh_thread = threading.Thread(target=self.periodic_credential_refresh, daemon=True)
        credential_refresh_thread.start()
        
        # Start watching for workload changes (Deployments, DaemonSets, StatefulSets)
        try:
            self.watch_workloads()
        except KeyboardInterrupt:
            logger.info("Operator stopped by user")
        except Exception as e:
            logger.error(f"Operator failed: {e}")
            sys.exit(1)

if __name__ == "__main__":
    operator = ECRProtectionOperator()
    operator.run()
