# GuardURL AWS Terraform Stack (`infra/terraform/`)

Provisions a complete single-host production GuardURL deployment on AWS:
- VPC (`10.40.0.0/16`), public subnet, Internet Gateway, Security Group (`80`, `443`, optional `22`)
- Private versioned SSE-AES256 S3 bucket for ML ONNX artifacts (`guardurl-artifacts-<account>-<env>`)
- Least-privilege IAM Role + Instance Profile (S3 read-only + `AmazonSSMManagedInstanceCore`)
- Ubuntu 24.04 EC2 (`t3.xlarge`, 50 GiB encrypted `gp3`, IMDSv2 required) + Elastic IP + Caddy reverse proxy (`:80` / auto-TLS `:443`) + Docker Compose v2 full stack

## Quick Deploy from AWS CloudShell (Browser — Zero Local Installs)

1. Open **AWS Console -> CloudShell** (`us-east-1`).
2. Install Terraform if not already present in CloudShell:
   ```bash
   sudo yum install -y yum-utils shadow-utils
   sudo yum-config-manager --add-repo https://rpm.releases.hashicorp.com/AmazonLinux/hashicorp.repo
   sudo yum -y install terraform
   ```
3. Clone and deploy:
   ```bash
   git clone https://github.com/abdullasheikdev-code/GuardURL.git
   cd GuardURL/infra/terraform
   terraform init
   terraform apply -auto-approve
   ```
4. Upload `ml/export` and `ml/models` from your local PC (or via AWS S3 Console) into the `artifacts_s3_uri` bucket output by Terraform, then connect to `ec2_instance_id` via **AWS Systems Manager -> Session Manager** and start the stack:
   ```bash
   cd /opt/guardurl
   sudo ./scripts/fetch_artifacts_s3.sh
   sudo docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build --wait
   ```
