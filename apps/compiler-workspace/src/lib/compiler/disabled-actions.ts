export const DISABLED_SANDBOX_ACTIONS = [
  {
    id: 'native_binary_compile',
    label: 'Compile Native Binary (g++)',
    status: 'disabled' as const,
    reason:
      'Disabled: Invoking C++ compilation (g++) on user requests requires a dedicated ephemeral worker container (seccomp, rlimit, read-only rootfs, network-off) unavailable in this web tier.',
  },
  {
    id: 'python_resilient_pipeline',
    label: 'Run Python Resilient Pipeline (broker/worker/releaser)',
    status: 'disabled' as const,
    reason:
      'Disabled: Distributed resilient pipeline workers and release signing (resilient/cli.py) require isolated worker hosts, KMS/HSM role keys, and dual-operator Gate-A/B/P approval design.',
  },
  {
    id: 'custom_breach_corpus',
    label: 'Custom --dictionary / --breach-corpus Upload',
    status: 'disabled' as const,
    reason:
      'Disabled: Arbitrary host filesystem corpus paths are blocked pending object-storage quarantine and strict size/encoding verification.',
  },
] as const;
