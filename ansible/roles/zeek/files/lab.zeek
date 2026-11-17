##! Lab site policy, loaded from local.zeek.

# One JSON object per line: easy to ingest in Splunk (KV_MODE=json).
@load policy/tuning/json-logs

# Horizontal/vertical scan detection -> notice.log (Scan::Port_Scan, Scan::Address_Scan)
@load misc/scan

# SSH password guessing -> notice.log (SSH::Password_Guessing)
@load protocols/ssh/detect-bruteforcing

# Example customisation: be stricter than the default (20 failures / 30 min).
redef SSH::password_guesses_limit = 10;

# Add your own notice policies / scripts below (assignment: at least one).
