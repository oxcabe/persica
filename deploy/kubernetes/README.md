# Kubernetes Evaluation Manifests

[Deploy replicas on Kubernetes](../../docs/how-to/deploy-on-kubernetes.md) to rehearse startup against PostgreSQL 18. Follow the order in the guide. Applying everything at once can start the server before migration finishes.

- Choose [base](base/kustomization.yaml) for built-in Kubernetes resources or [managed](managed/kustomization.yaml) for cert-manager and Prometheus Operator.
- Use the [Secret templates](base/secrets.example.yaml) to identify the required names and keys. Both variants exclude the templates.
- After changing a Secret, [refresh the credentials in each pod](../../docs/how-to/deploy-on-kubernetes.md#refresh-pod-credentials).
