# Phantom-Membrane

Build a private Debian 13 amd64 image for a Generation 2 Hyper-V node. Start with the [builder guide](builder/README.md) and [Secure Boot lab](lab/README.md). Signed candidates, game data and enrollment keys belong outside the checkout.

The public checks exercise the recipe with synthetic inputs. The full candidate workflow runs only in a private repository. Sign a reviewed candidate offline with `Sign-Membrane.ps1` and test independent copies before promotion. Preserve the exact signed master without booting it.

The separate legacy WSL workflow continues to build the original root filesystem.
