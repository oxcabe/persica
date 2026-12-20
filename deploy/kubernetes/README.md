# Kubernetes Evaluation Manifests

Follow [Deploy Replicas on Kubernetes](../../docs/how-to/deploy-on-kubernetes.md) to start two Persica replicas against a PostgreSQL 18 primary. Apply the resources in the order shown there. Applying the whole directory at once can start the replicas before migration finishes.

Choose the [base manifests](base/kustomization.yaml) for built-in Kubernetes resources. The [managed overlay](managed/kustomization.yaml) adds certificate issuance through cert-manager and metrics collection through Prometheus Operator.

Both variants omit the [Secret templates](base/secrets.example.yaml). Use the names and keys in that file to provision credentials separately. When credentials change, [replace the pods that use them](../../docs/how-to/deploy-on-kubernetes.md#refresh-pod-credentials).
