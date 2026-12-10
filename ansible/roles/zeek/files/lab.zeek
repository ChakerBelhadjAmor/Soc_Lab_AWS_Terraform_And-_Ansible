##! Lab site policy, loaded from local.zeek.

# One JSON object per line: easy to ingest in Splunk (KV_MODE=json).
@load policy/tuning/json-logs

# SSH password guessing -> notice.log (SSH::Password_Guessing)
@load protocols/ssh/detect-bruteforcing

# Be stricter than the default (30 failures per interval).
redef SSH::password_guesses_limit = 10;

# ---------------------------------------------------------------------------
# Port-scan detector (custom). Recent Zeek releases no longer ship misc/scan,
# so this counts the distinct destination ports each source touches on each
# destination within a time window and raises LabScan::Port_Scan -> notice.log.
# ---------------------------------------------------------------------------
@load base/frameworks/notice
@load base/frameworks/sumstats

module LabScan;

export {
	redef enum Notice::Type += { Port_Scan };

	## Distinct destination ports from one source to one host within the window.
	const port_threshold: double = 25.0 &redef;

	## Observation window.
	const scan_window = 1min &redef;
}

event zeek_init()
	{
	local r = SumStats::Reducer($stream="labscan.port", $apply=set(SumStats::UNIQUE));

	SumStats::create([$name="labscan.port-scan",
	                  $epoch=scan_window,
	                  $reducers=set(r),
	                  $threshold_val(key: SumStats::Key, result: SumStats::Result) =
		                  {
		                  return result["labscan.port"]$unique + 0.0;
		                  },
	                  $threshold=port_threshold,
	                  $threshold_crossed(key: SumStats::Key, result: SumStats::Result) =
		                  {
		                  local u = result["labscan.port"]$unique;
		                  NOTICE([$note=Port_Scan,
		                          $src=key$host,
		                          $msg=fmt("%s probed %d distinct ports on %s within %s",
		                                   key$host, u, key$str, scan_window)]);
		                  }]);
	}

# Every new connection counts one observation: key = (source, destination),
# observed value = destination port.
event new_connection(c: connection)
	{
	SumStats::observe("labscan.port",
	                  SumStats::Key($host=c$id$orig_h, $str=cat(c$id$resp_h)),
	                  SumStats::Observation($str=cat(c$id$resp_p)));
	}

# Add your own notice policies / scripts below.
