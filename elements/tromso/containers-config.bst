kind: script
description: Install /etc/containers/policy.json needed by bootc at runtime. This is the only element that owns the file. The
  containers-common package installs it to the 'sysconf' split (%{sysconfdir}/**),
  which is excluded by the tromso-runtime compose (only 'runtime, bootc,
  ostree-boot' are included). Installing it here in a dedicated element ensures
  it lands in the 'runtime' split and is present in the final OCI image. The
  default stays open, but ghcr.io/tuna-os/tromso requires a sigstore signature
  by the shipped key at /usr/lib/pki/containers/tromso.pub (#659).

build-depends:
- freedesktop-sdk.bst:public-stacks/runtime-gnu.bst
- freedesktop-sdk.bst:public-stacks/runtime-minimal.bst

variables:
  strip-binaries: ''

config:
  commands:
  - |
    install -Dm644 /dev/stdin "%{install-root}/etc/containers/policy.json" <<'EOF'
    {
        "default": [
            {
                "type": "insecureAcceptAnything"
            }
        ],
        "transports": {
            "docker": {
                "ghcr.io/tuna-os/tromso": [
                    {
                        "type": "sigstoreSigned",
                        "keyPath": "/usr/lib/pki/containers/tromso.pub",
                        "signedIdentity": {
                            "type": "matchRepository"
                        }
                    }
                ]
            }
        }
    }
    EOF
  - |
    install -Dm644 /dev/stdin "%{install-root}%{indep-libdir}/pki/containers/tromso.pub" <<'EOF'
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeJ6E6I2F+5bZj444WzLO7/Wc8gMt
    M+DuFRpTTw++v0caoFMnEEZ4dHuoZlneUb6eC11BNADK5XGtpBbHToEhdQ==
    -----END PUBLIC KEY-----
    EOF
  - |
    install -Dm644 /dev/stdin "%{install-root}%{sysconfdir}/containers/registries.d/tuna-os-tromso.yaml" <<'EOF'
    docker:
      ghcr.io/tuna-os/tromso:
        use-sigstore-attachments: true
    EOF

public:
  bst:
    split-rules:
      runtime:
        (>):
        - '%{sysconfdir}/containers/policy.json'
        - '%{sysconfdir}/containers/registries.d/tuna-os-tromso.yaml'
        - '%{indep-libdir}/pki/containers/tromso.pub'
