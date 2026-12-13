"""
cybersentry_sim - controlled traffic simulation for testing CyberSentry.

Standalone: uses only the Python standard library and does not import
any CyberSentry code. Every profile reproduces the *flow shape* (protocol,
ports, packet counts, byte sizes, connection outcome) of a TON_IoT
category against a lab target the operator controls. No exploits, no
malware, no real credentials, no destructive actions.
"""
__version__ = "1.0.0"
APP_NAME = "CyberSentry Live Simulation"
