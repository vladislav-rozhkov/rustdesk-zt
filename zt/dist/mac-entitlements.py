"""Emit the signed app's entitlements using its decoded Developer ID profile."""
import plistlib
import sys

with open("flutter/macos/Runner/Release.entitlements", "rb") as f:
    release = plistlib.load(f)
with open(sys.argv[1], "rb") as f:
    allowed = plistlib.load(f)["Entitlements"]

app_id = allowed["com.apple.application-identifier"]
prefix, bundle_id = app_id.split(".", 1)
if bundle_id != sys.argv[2]:
    sys.exit("Developer ID profile does not match the application bundle ID")
if not {app_id, prefix + ".*"}.intersection(allowed["keychain-access-groups"]):
    sys.exit("Developer ID profile does not authorize the application keychain group")
release["com.apple.application-identifier"] = app_id
release["com.apple.developer.team-identifier"] = allowed["com.apple.developer.team-identifier"]
release["keychain-access-groups"] = [app_id]
plistlib.dump(release, sys.stdout.buffer)
