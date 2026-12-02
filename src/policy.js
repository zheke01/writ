// Evaluates one agent request against a verified mandate. Reads counters only; the caller increments on allow.
const deny = (clause, reason) => ({ allow: false, clause, reason: `clause ${clause}: ${reason}` });

// Exact match on the part after the last '@'; no '@' means no domain (fails closed).
const domainOf = (addr) => {
  const at = addr.lastIndexOf('@');
  return at < 0 ? null : addr.slice(at + 1).toLowerCase();
};

const SINGLE_ADDRESS = /^[^\s@,;<>"]+@[^\s@,;<>"]+$/;

export function evaluate(mandate, req, counters, now = new Date()) {
  const d = mandate.authorization_details.find(x => x.type === req.type);
  if (!d) return deny('scope.no_type', `no authorization for type "${req.type}"`);
  const t = d.type;
  if (!d.locations.includes(req.location))
    return deny(`${t}.location`, `location "${req.location}" not granted (granted: ${d.locations.join(', ')})`);
  if (!d.actions.includes(req.action))
    return deny(`${t}.actions`, `action "${req.action}" not granted (granted: ${d.actions.join(', ')})`);

  const c = d.constraints ?? {};
  const recipient = req.recipient?.toLowerCase();
  // shortcut: metered/recipient constraints hard-wired to action "send", generalize when a second metered action exists.
  const sends = req.action === 'send';
  // A multi-address or display-name "to" could smuggle a second recipient past the domain check.
  if (sends && c.recipient_domain !== undefined && !SINGLE_ADDRESS.test(req.recipient ?? ''))
    return deny(`${t}.recipient_domain`, `recipient "${req.recipient}" is not a single address`);
  if (sends && c.recipient_domain !== undefined && domainOf(recipient ?? '') !== c.recipient_domain.toLowerCase())
    return deny(`${t}.recipient_domain`, `recipient "${req.recipient}" is outside allowed domain ${c.recipient_domain}`);
  // NaN from an unparseable until fails this comparison, so the window closes (fail closed).
  if (c.time_window !== undefined && !(new Date(now).getTime() < Date.parse(c.time_window.until)))
    return deny(`${t}.time_window`, `window closed at ${c.time_window.until}`);

  const totalKey = `${mandate.id}:${t}`;
  const used = counters.total[totalKey] ?? 0;
  if (sends && c.max_total !== undefined && used >= c.max_total)
    return deny(`${t}.max_total`, `${used} of ${c.max_total} total already used`);
  if (sends && c.max_per_subject !== undefined) {
    if (!recipient) return deny(`${t}.max_per_subject`, 'recipient required to count per subject');
    const n = counters.perSubject[`${totalKey}:${recipient}`] ?? 0;
    if (n >= c.max_per_subject) return deny(`${t}.max_per_subject`, `${recipient} already has ${n} of ${c.max_per_subject}`);
  }
  return { allow: true, clause: null, reason: null };
}
