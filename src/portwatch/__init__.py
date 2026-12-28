"""PortWatch - Windows security assessment toolkit for penetration testers.

Modules:
    platform_check          - OS/dependency/permission checks
    logging_setup            - structured, quiet logging
    models                   - shared dataclasses
    usb_recon                 - USB/HID device reconnaissance
    hid_assessment            - HID device risk assessment
    attack_simulation         - controlled, consent-gated scenario simulation
    security_control_validation - Windows security configuration checks
    event_investigation        - Windows Event Log filtering & timeline
    detection_evaluation       - TP/TN/FP/FN, precision/recall scoring
    mitre_mapping              - MITRE ATT&CK technique reference
    report                     - HTML report generation
    csv_export                 - CSV export helpers
    menu                       - interactive workflow orchestration
"""

__version__ = "1.8.1"
