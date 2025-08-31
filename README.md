# ECR Protection Operator

A Kubernetes operator that automatically protects Amazon ECR (Elastic Container Registry) images used in EKS (Elastic Kubernetes Service) deployments by adding lifecycle protection tags.

## 🎯 What It Does

The ECR Protection Operator automatically monitors your Kubernetes cluster for Deployments, DaemonSets, and StatefulSets, and protects the ECR images they use from being accidentally deleted by ECR lifecycle policies.

### Key Features

- **Automatic Protection**: Monitors Kubernetes workloads and protects their ECR images in real-time
- **Multi-Cluster Support**: Supports multiple EKS clusters with cluster-specific protection tags
- **Cross-Account ECR**: Can protect images in ECR repositories across different AWS accounts
- **Smart Cleanup**: Automatically manages protection tags when deployments are updated or deleted
- **Comprehensive Coverage**: Protects images from Deployments, DaemonSets, and StatefulSets
- **Configurable Filtering**: Exclude specific namespaces or include only specific deployments

## 🏗️ Architecture

```mermaid
graph TB
    subgraph "Kubernetes Cluster"
        K8S[Kubernetes API Server]
        subgraph "ECR Protection Operator Pod"
            OP[ECR Protection Operator]
            KW[Kubernetes Watchers]
            CR[Credential Manager]
            PC[Periodic Cleanup]
        end
    end
    
    subgraph "AWS Services"
        ECR[Amazon ECR]
        STS[STS Service]
        IAM[IAM Roles]
    end
    
    subgraph "Workloads"
        D[Deployments]
        DS[DaemonSets]
        SS[StatefulSets]
    end
    
    K8S --> KW
    KW --> OP
    D --> OP
    DS --> OP
    SS --> OP
    
    OP --> CR
    CR --> STS
    STS --> IAM
    OP --> ECR
    
    OP --> PC
    PC --> ECR
    
    style OP fill:#ff6b6b
    style ECR fill:#4ecdc4
    style K8S fill:#45b7d1
```

## 🔄 How It Works

### 1. Image Protection Process

```mermaid
sequenceDiagram
    participant K8S as Kubernetes API
    participant OP as ECR Protection Operator
    participant ECR as Amazon ECR
    participant STS as AWS STS
    
    K8S->>OP: Deployment Created/Updated
    OP->>OP: Extract ECR Images
    OP->>STS: Assume Cross-Account Role (if needed)
    STS->>OP: Temporary Credentials
    OP->>ECR: Check Image Exists
    ECR->>OP: Image Details
    OP->>ECR: Clean Up Old Protection Tags
    OP->>ECR: Add New Protection Tag
    ECR->>OP: Tag Created
    OP->>OP: Log Protection Status
```

### 2. Protection Tag Format

The operator creates protection tags with the following format:

```
eks-active-{cluster-id}-{deployment-name}-{image-tag}
```

**Examples:**
- `eks-active-prod-cluster-nginx-deployment-v1.2.3`
- `eks-active-dev-cluster-redis-cache-latest`
- `eks-active-staging-cluster-api-server-sha256-abc123`

### 3. Tag Lifecycle Management

```mermaid
stateDiagram-v2
    [*] --> NoProtection: Image Deployed
    NoProtection --> ActiveProtection: Operator Detects
    ActiveProtection --> InactiveProtection: Deployment Updated
    InactiveProtection --> ActiveProtection: Image Reused
    InactiveProtection --> [*]: Periodic Cleanup
    ActiveProtection --> [*]: Deployment Deleted
```

## 🚀 Quick Start

### Prerequisites

- EKS cluster with proper IAM roles configured
- ECR repositories with lifecycle policies
- Python 3.9+ (for local development)

### 1. Build and Deploy

```bash
# Build the Docker image
docker build -t ecr-protection-operator .

# Deploy to your EKS cluster
kubectl apply -f deployment.yaml
```

### 2. Configuration

Set the following environment variables:

```yaml
env:
  - name: CLUSTER_ID
    value: "your-cluster-name"  # Required: Unique identifier for your cluster
  - name: AWS_REGION
    value: "ap-south-1"         # Optional: AWS region (default: ap-south-1)
  - name: ECR_CROSS_ACCOUNT_ROLE
    value: "arn:aws:iam::ACCOUNT:role/ECRCrossAccountRole"  # Optional: For cross-account ECR
  - name: EXCLUDED_NAMESPACES
    value: "kube-system,kube-public,kube-node-lease"  # Optional: Namespaces to skip
  - name: INCLUDED_DEPLOYMENTS
    value: "nginx,redis,api-server"  # Optional: Only protect specific deployments
  - name: TEST_MODE
    value: "false"  # Optional: Enable test mode for limited protection
```

### 3. IAM Permissions

The operator needs the following IAM permissions:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ecr:DescribeRepositories",
                "ecr:DescribeImages",
                "ecr:BatchGetImage",
                "ecr:PutImage",
                "ecr:BatchDeleteImage"
            ],
            "Resource": "*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "sts:AssumeRole"
            ],
            "Resource": "arn:aws:iam::*:role/ECRCrossAccountRole"
        }
    ]
}
```

## 📊 Monitoring and Logging

### Log Levels

The operator provides detailed logging at different levels:

- **INFO**: Normal operations, protection events
- **WARNING**: Non-critical issues, retries
- **ERROR**: Critical failures, credential issues
- **DEBUG**: Detailed debugging information

### Key Metrics to Monitor

1. **Protection Success Rate**: Number of successfully protected images
2. **Credential Refresh Events**: Cross-account role assumption frequency
3. **Cleanup Operations**: Periodic cleanup of old protection tags
4. **Error Rates**: Failed protection attempts

### Sample Logs

```
2024-01-15 10:30:15 - ecr-protection-operator - INFO - Protected image: nginx:1.21 with tag: eks-active-prod-cluster-nginx-deployment-1.21
2024-01-15 10:30:16 - ecr-protection-operator - INFO - Deactivating old tag: eks-active-prod-cluster-nginx-deployment-1.20 -> eks-inactive-prod-cluster-nginx-deployment-1.20
2024-01-15 10:35:00 - ecr-protection-operator - INFO - Proactive credential refresh - expires in 0:15:30
```

## 🔧 Advanced Configuration

### Cross-Account ECR Setup

For protecting images in ECR repositories across different AWS accounts:

1. **Create IAM Role in ECR Account:**
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "AWS": "arn:aws:iam::OPERATOR_ACCOUNT:role/EKSNodeRole"
            },
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {
                    "sts:ExternalId": "ecr-protection-lambda"
                }
            }
        }
    ]
}
```

2. **Attach ECR Permissions:**
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "ecr:DescribeRepositories",
                "ecr:DescribeImages",
                "ecr:BatchGetImage",
                "ecr:PutImage",
                "ecr:BatchDeleteImage"
            ],
            "Resource": "*"
        }
    ]
}
```

### Test Mode

Enable test mode to protect only specific deployments:

```bash
export TEST_MODE=true
export INCLUDED_DEPLOYMENTS="nginx-deployment,redis-cache"
```

## 🛠️ Troubleshooting

### Common Issues

1. **Credential Expiration**
   ```
   ERROR - Cross-account role assumption failed: ExpiredTokenException
   ```
   **Solution**: Check IAM role permissions and external ID configuration

2. **ECR Access Denied**
   ```
   ERROR - Image exists in ECR but access denied
   ```
   **Solution**: Verify ECR repository permissions and IAM policies

3. **Kubernetes API Connection**
   ```
   ERROR - Failed to load Kubernetes configuration
   ```
   **Solution**: Ensure proper RBAC permissions and service account configuration

### Debug Mode

Enable debug logging for troubleshooting:

```python
logging.basicConfig(level=logging.DEBUG)
```

## 🔄 Lifecycle Management

### Protection Tag States

| State | Tag Format | Description |
|-------|------------|-------------|
| Active | `eks-active-*` | Currently deployed and protected |
| Inactive | `eks-inactive-*` | Previously deployed, now inactive |
| Cleaned | (removed) | Removed by periodic cleanup |

### Cleanup Process

The operator performs periodic cleanup every hour:

1. **Duplicate Tag Cleanup**: Removes duplicate active/inactive tags
2. **Old Protection Cleanup**: Converts old active tags to inactive (disabled by default)

## 📈 Performance Considerations

- **Concurrent Processing**: Uses threading for multiple workload watchers
- **Credential Caching**: Caches AWS credentials with proactive refresh
- **Batch Operations**: Uses ECR batch operations for efficiency
- **Retry Logic**: Implements exponential backoff for transient failures

---

**Note**: This operator is designed to work with ECR lifecycle policies. Make sure your ECR repositories have appropriate lifecycle policies configured to take advantage of the protection tags.
