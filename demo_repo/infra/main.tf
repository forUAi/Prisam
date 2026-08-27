resource "aws_s3_bucket" "reports" {
  bucket = "acme-reports"
  acl    = "public-read"
}
resource "aws_security_group" "web" {
  ingress {
    cidr_blocks = ["0.0.0.0/0"]
    from_port   = 22
  }
}
resource "aws_db_instance" "core" {
  storage_encrypted = false
  password          = "changeme"
}
