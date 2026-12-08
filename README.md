# vpc-egress-filter

A VPC egress filter for AI agents. Data exfiltration prevention, in the network path.

**Problem:** an agent that is prompt-injected or buggy can send your data to any server it can reach.

**Fix:** a small forward proxy in Go (stdlib only) with one allow list and deny by default.

## What it blocks

- Any host not in [allowlist.yaml](allowlist.yaml). It gets a 403 and is never dialed. Matching is exact and case insensitive, so subdomains are not implied.
- Ports other than 80 (HTTP) and 443 (HTTPS via `CONNECT`).
- An allowed name that resolves to a non-public address (private, loopback, link local such as cloud
  metadata, unspecified, reserved). The address is checked as it is dialed, which also covers DNS rebinding.
  There is no opt-out, so hosts reached over private IPs do not work.
- Everything, if the allow list is missing, empty or malformed (startup fails) or the audit log cannot be written.

Every attempt is logged as one JSON line to `audit.log` and stdout:
`time`, `host`, `path`, `method`, `allowed`, `reason`.
A request that passes the allow list but resolves to a non-public address gets a second line with `allowed: false`.

**What it does not block:**

- Data sent *to* an allowed host, such as a push to an attacker's GitHub repo or a call with an attacker's API key.
- Anything inside HTTPS. TLS is not decrypted, so `path` is empty for `CONNECT`, and the TLS server name is not checked.
- Traffic that skips the proxy. Your network must deny all other egress.
- DNS leaks. A resolver that answers public names, including the one built into a VPC or cluster, can
  carry data out inside lookups.

Plain HTTP protocol upgrades (such as `ws://`) are not forwarded.

There is no client authentication, so never expose the proxy to the internet.

## Run locally

```sh
go run .
```

It listens on `:8080` (all interfaces). To keep it local: `LISTEN_ADDR=127.0.0.1:8080 go run .`
Other settings: `ALLOWLIST_PATH`, `AUDIT_LOG_PATH`. Restart after editing the allow list.
Point clients at it with `HTTPS_PROXY=http://localhost:8080` and `HTTP_PROXY=http://localhost:8080`.

## Demo

With the proxy running, in a second terminal (3 allowed and 3 blocked hosts, needs internet and curl):

```sh
sh scripts/demo.sh
```

## Deploy with Terraform (AWS)

Creates a VPC, ECS Fargate service, internal Network Load Balancer (TCP 8080), ECR repo and CloudWatch Logs.
**This costs money** (NAT gateway, NLB, Fargate).

> **Status:** this stack has passed `terraform validate` only. It has not been applied, so HTTPS through
> the NLB is untested.
>
> **DNS:** agent subnets have no internet route, but the VPC's built-in DNS resolver answers public names, and
> security groups do not filter it. The stack adds Route 53 Resolver DNS Firewall ([terraform/dns.tf](terraform/dns.tf)).
> It allows only the hosts in `allowlist.yaml` (exact names, no subdomains) plus the AWS names the proxy needs
> (ECR, S3, CloudWatch Logs, the NLB), and answers NXDOMAIN for everything else. It applies to the whole VPC, so
> do not run other workloads there. After editing `allowlist.yaml`, run `terraform apply` as well as redeploying.
> Untested in AWS: if tasks fail to start, a needed name is probably blocked. Turn on Resolver query logging to
> see which.
>
> The NLB drops TCP connections that are idle for 350 seconds by default.

Run from the repo root with AWS credentials set. Review each plan before approving it.

```sh
terraform -chdir=terraform init
terraform -chdir=terraform apply -target=aws_ecr_repository.proxy
REPO=$(terraform -chdir=terraform output -raw ecr_repository_url)
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin "${REPO%%/*}"
docker build --platform linux/amd64 -t "$REPO:v1" .
docker push "$REPO:v1"
terraform -chdir=terraform apply
```

The image includes `allowlist.yaml`. To change it, rebuild with a new tag and set `-var image_tag=...`.
Remove everything with `terraform -chdir=terraform destroy` (empty the ECR repo first).

## Deploy with Kubernetes

Use this **only if your app already runs in Kubernetes**. Do not start a cluster just for this.

1. Build and push the image to your registry, then set `image:` in [k8s/deployment.yaml](k8s/deployment.yaml).
2. Run `kubectl apply -n YOUR_NAMESPACE -f k8s/`
3. On agent pods, set the label `egress: filtered` and set `HTTP_PROXY` and `HTTPS_PROXY` to `http://vpc-egress-filter:8080`.

The [NetworkPolicy](k8s/networkpolicy.yaml) is an example. It needs a network plugin that enforces it.
After editing the ConfigMap, run `kubectl rollout restart deployment/vpc-egress-filter -n YOUR_NAMESPACE`.

## Testing

```sh
gofmt -l .
go vet ./...
go test ./...
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
```

The last two are the linter ([.golangci.yml](.golangci.yml)) and the known-vulnerability scanner. The first run
downloads them. [CI](.github/workflows/ci.yml) runs all of these on every pull request, plus Terraform
validation and a Docker build. If `govulncheck` reports a Go standard library issue, raise the `go` version in `go.mod`.

Needs Go 1.27.4 or newer. An older Go downloads the right version on its own. `gofmt -l .` should print nothing. Tests use local servers and do not need the internet.

## License

[MIT](LICENSE)
