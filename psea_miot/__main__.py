from __future__ import annotations

import argparse


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PSEA-MIoT prototype. Use psea_miot.gateway, psea_miot.iot_device, or psea_miot.client."
    )
    parser.print_help()


if __name__ == "__main__":
    main()
