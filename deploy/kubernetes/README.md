# Kubernetes Manifests

Follow [Deploying Persica on Kubernetes](../../docs/how-to/deploy-on-kubernetes.md) to build the images, provision credentials, and apply the migration, server, and reconciliation phases in order.

- The [base](base/kustomization.yaml) uses built-in Kubernetes resources.
- The [managed overlay](managed/kustomization.yaml) adds cert-manager and Prometheus Operator resources.
- The [Secret examples](base/secrets.example.yaml) describe required file names. Neither Kustomization includes credentials.
