// The OG card, shared by card.html (one card, for scripts/render_card.py's screenshots),
// gallery.html and compare.html (previews). Also the description helpers the detail page
// (view.html) uses: el, buildDesc, ELEMENT_COLORS.
//
// The card (card.css): the header, the elements, then everything the soul break itself
// grants, by name, as a list per group ("Self: A, B, C"). The embed's description
// (og:description) carries the details.

// Each element's color: the card's element dots and the detail page's.
const ELEMENT_COLORS = {
	Fire: '#f06e5a',
	Ice: '#78c8eb',
	Lightning: '#c8aafa',
	Earth: '#c8a064',
	Wind: '#8cdcaa',
	Water: '#6eaaeb',
	Holy: '#f0e196',
	Dark: '#b48cd7',
	Poison: '#b482c8',
	NE: '#96a0b4',
};

function el(tag, cls, text) {
	const node = document.createElement(tag);
	if (cls) node.className = cls;
	if (text != null) node.textContent = text;
	return node;
}

// The sheet's text with each [Status] in a span of its own (.status).
function appendRich(container, text) {
	const re = /(\[[^\]]+\])/g;
	let last = 0,
		m;
	while ((m = re.exec(text))) {
		if (m.index > last) container.append(text.slice(last, m.index));
		container.append(el('span', 'status', m[1]));
		last = re.lastIndex;
	}
	if (last < text.length) container.append(text.slice(last));
}

// A soul break's full description for the detail page. `data` is a plain string, or an
// array of segments: a string is lead text; a {name, text} segment is a section
// ("Crystal Force I: …"), each its own .section (alternate ones also .alt).
// biome-ignore lint/correctness/noUnusedVariables: called by view.html
function buildDesc(data) {
	const desc = el('div', 'desc');
	const segments = Array.isArray(data) ? data : [data];
	let alt = false;
	for (const seg of segments) {
		if (typeof seg === 'string') {
			appendRich(desc, seg);
			desc.append(' ');
		} else {
			const sec = el('span', alt ? 'section alt' : 'section');
			alt = !alt;
			if (seg.name) {
				const condition = seg.condition ? ` (${seg.condition})` : '';
				const slot = seg.slot ? `${seg.slot} | ` : '';
				const seg_name = `${slot} ${seg.name}${condition}:`;
				sec.append(el('span', 'term', seg_name), ' ');
			}
			appendRich(sec, seg.text || '');
			desc.append(sec, ' ');
		}
	}
	return desc;
}

// The card for one soul break. Returns { card, img } so a caller can wait for the icon
// to load before it screenshots; finishCard fits it once the fonts are in.
// biome-ignore lint/correctness/noUnusedVariables: called by card.html and gallery.html
function buildCard(sb) {
	// names without the character the header already gives
	const shownName = n => withoutCharacter(n, sb.character);
	const card = el('div', 'card mini');
	const { entries, groups, mode } = targetContent(sb);

	const img = el('img');
	img.src = sb.image_url;
	img.alt = '';
	const icon = el('div', 'icon');
	icon.append(img);
	// A shared soul break has no character ("-"): its name takes the first line.
	const shared = !sb.character || /^[-–—]$/.test(sb.character.trim());
	const line1 = el('div', 'line1');
	line1.append(el('span', 'character', shared ? sb.name : sb.character), el('span', 'version', sb.sb_version));
	const line2 = el('div', 'line2');
	if (!shared) line2.append(el('span', 'name', sb.name));
	const facts = [
		(sb.type || '')
			.trim()
			.toUpperCase()
			.replace(/^[?-]$/, ''),
		(sb.target || '').toLowerCase(),
	]
		.filter(Boolean)
		.join(', ');
	line2.append(el('span', 'facts', shared ? facts.replace(/^./, c => c.toUpperCase()) : facts));
	const ident = el('div', 'ident');
	ident.append(line1, line2);
	if (entries.length) {
		const line3 = el('div', 'line3');
		line3.append(el('span', 'tag', 'Entry'), plainText(tidyText(entries.map(compactAttack).join(', then '))));
		ident.append(line3);
	}
	const header = el('div', 'header');
	header.append(icon, ident);

	// Each group's names. A status is its name alone; an effect with no name keeps its text
	// (line.clauses, all shown). Only what the soul break itself grants: what its modes
	// trigger (chases, commands, follow-ups) is for the embed's description.
	const plainRow = r => r.name && !r.def && !r.follows?.length;
	const sinks = r => plainRow(r) && r.common;
	const built = [];
	for (const [who, g] of groups) {
		const [band, subset] = who.split(':');
		// well-known name-only statuses go last in their group, on one line
		const rows = [...g.rows.filter(r => !sinks(r)), ...g.rows.filter(sinks)];
		const lines = [];
		let plain = null; // statuses that say it all in their name share a line
		for (const r of rows) {
			if (plainRow(r)) {
				if (plain && plain.common !== !!r.common) plain = null; // well-known ones on their own line
				if (!plain) {
					plain = el('div', 'item');
					plain.common = !!r.common;
					plain.dataset.kind = r.common ? 'common' : 'named';
					lines.push(plain);
				} else plain.append(', ');
				plain.append(el('span', r.common ? 'sname common' : 'sname', slashBreaks(shownName(r.name))));
				if (r.cond)
					plain.append(el('span', 'def', ` ${plainText(tidyText(r.cond).replace(/^./, c => c.toLowerCase()))}`));
				continue;
			}
			plain = null;
			const line = el('div', 'item');
			line.dataset.kind = r.text ? 'text' : r === mode || r.tierMode ? 'mode' : 'status';
			if (r.text) {
				line.clauses = clausesOf(tidyText(r.text)).map(plainText);
				line.append(el('span', 'def full'));
			} else {
				line.append(el('span', 'sname', slashBreaks(shownName(r.name))));
				if (r.cond) line.append(el('span', 'def', ` ${plainText(r.cond)}`));
			}
			lines.push(line);
		}
		if (lines.length) built.push({ who, label: subset ?? WHO[band], band, lines, minor: rows.every(sinks) });
	}
	built.sort((a, b) => a.minor - b.minor || groupRank(a.who) - groupRank(b.who));

	const list = el('div', 'who-list');
	for (const g of built) {
		const node = el('div', `who ${g.band}`);
		const body = el('div', 'who-items');
		const band = g.who.includes(':') ? 'subset' : g.band;
		for (const line of g.lines) line.dataset.band = band;
		body.append(...g.lines);
		// a short last word ("Warrior I", "FF IV") never sits alone on a line
		node.append(el('div', 'who-label', g.label.replace(/ (\S{1,3})$/, '\u00a0$1')), body);
		list.append(node);
	}

	card.append(header);
	const marks = elementMarks(sb.elements);
	if (marks.children.length) {
		const row = el('div', 'elem-row');
		row.append(marks);
		card.append(row);
	}
	card.append(list);
	return { card, img };
}

// ---- Reading the sheet's wording ----

const NUMBER_WORDS = {
	one: 1,
	two: 2,
	three: 3,
	four: 4,
	five: 5,
	six: 6,
	seven: 7,
	eight: 8,
	nine: 9,
	ten: 10,
	eleven: 11,
	twelve: 12,
	thirteen: 13,
	fourteen: 14,
	fifteen: 15,
	sixteen: 16,
	seventeen: 17,
	eighteen: 18,
	nineteen: 19,
	twenty: 20,
};

// "Seven single ranged attacks (1.10 each) capped at 19999, grants …"
// Hits may be tiered ("4/6/8 single attacks"); the kind may name elements
// ("Six Fire/NE or Lightning/NE single ranged attacks").
const ATTACK_RE =
	/^([\w/]+)\s+([\w\s/-]*?)\s*attacks?\s*\(([\d.?/]+(?:\s+or\s+[\d.?/]+)?)(?:\s+each)?\)(?:\s*capped at ([\d,/]+))?\s*[,;.]?\s*/i;

function parseAttack(text) {
	const m = ATTACK_RE.exec(text || '');
	if (!m) return null;
	const hits = /^\d+$/.test(m[1]) ? +m[1] : /^\d+(?:\/\d+)+$/.test(m[1]) ? m[1] : NUMBER_WORDS[m[1].toLowerCase()];
	if (!hits) return null;
	const kind = /group/i.test(m[2]) ? 'group' : /random/i.test(m[2]) ? 'random' : 'single';
	const cap = m[4]
		?.split('/')
		.map(n => (+n.replace(/,/g, '')).toLocaleString('en-US'))
		.join('/');
	let ranged = /ranged/i.test(m[2]);
	let rest = text.slice(m[0].length).trim();
	// "…capped at 99,999, ranged. Grants …": the trailing "ranged" belongs to the kind
	rest = rest.replace(/^ranged\b\s*[,.;]?\s*/i, () => {
		ranged = true;
		return '';
	});
	rest = rest.charAt(0).toUpperCase() + rest.slice(1);
	const alts = m[3].trim().split(/\s+or\s+/);
	const mult = alts.every(a => a === alts[0]) ? alts[0] : alts.join(' or ');
	return { hits, kind, ranged, mult, cap, rest };
}

// Effects by who they land on (enemy, party, self), read from the effect text's grammar:
// the fallback when the ability parser's card_effects don't cover a soul break.

const SPLIT_ATTACK = new RegExp(
	`^(?:${Object.keys(NUMBER_WORDS).join('|')}|\\d[\\d/]*|single-target|group)\\b[\\w\\s/-]*?attacks?\\b`,
	'i',
);
const SPLIT_VERB = /^(activates|grants|grant|causes|restores|removes|revives|inflicts|dispels|heals)\b/i;
const SPLIT_RECIP =
	/\bto (the user|user|party|self|the targets?|all targets|all (?:other )?allies|allies|the party|all [\w\s-]+? allies|[\w-]+ allies|allies in the [\w ]+? row)\b/i;
const SPLIT_DUR = /for \d+ seconds\s*$/i;
// recipient phrases that the band label makes redundant (specific ones like
// "to all Knight allies" are kept: they're information)
// "to all allies in the front row" is information, not a plain recipient.
const PLAIN_RECIP =
	/\s*\bto (the user|user|self|party|the party|all allies|all targets|the targets?)\b(?!\s+(?:in|with|of|from)\b)/i;

// A soul break aimed at one ally ("Single ally") calls that ally "the target".
const isSingleAlly = sbTarget => /\bally\b/i.test(sbTarget || '') && !/\ballies\b/i.test(sbTarget || '');

function bandOf(recipient, sbTarget) {
	const r = recipient.toLowerCase();
	if (['the user', 'user', 'self'].includes(r)) return 'self';
	if (['the target', 'the targets', 'all targets'].includes(r)) return isSingleAlly(sbTarget) ? 'ally' : 'enemy';
	return 'party';
}

// Split on top-level ", " / " and " / "; " (not inside [] or ()), and lines.
function splitTop(text) {
	const out = [];
	for (const line of text.split('\n')) {
		let depth = 0,
			cur = '',
			i = 0;
		outer: while (i < line.length) {
			const c = line[i];
			if (c === '[' || c === '(') depth++;
			else if (c === ']' || c === ')') depth--;
			if (depth === 0) {
				for (const sep of [', and ', ', ', ' and ', '; ']) {
					if (!line.startsWith(sep, i)) continue;
					// "and" starts a new clause only before a verb ("… and grants [X]"); in
					// "based on ATK and MAG" it's part of the clause
					if (sep.endsWith('and ') && !SPLIT_VERB.test(line.slice(i + sep.length))) break;
					out.push(cur.trim());
					cur = '';
					i += sep.length;
					continue outer;
				}
			}
			cur += c;
			i++;
		}
		out.push(cur.trim());
	}
	return out.filter(Boolean);
}

// Text -> [{band, text, attack}] in reading order.
function classifyEffects(text, sbTarget) {
	const t = (sbTarget || '').toLowerCase();
	const toAllies = t.includes('all') ? t.includes('all') && !t.includes('enem') : t.includes('ally');
	// a "Single ally" soul break's heals and grants go to that one ally
	const allies = isSingleAlly(sbTarget) ? 'ally' : 'party';
	const fallback = t === 'self' ? 'self' : toAllies ? allies : t.includes('enem') ? 'enemy' : 'self';
	const grantDefault = toAllies ? allies : 'self';
	const defaultFor = verb =>
		['attack', 'causes', 'inflicts', 'dispels'].includes(verb)
			? 'enemy'
			: ['grants', 'grant', 'restores', 'removes', 'revives', 'heals'].includes(verb)
				? grantDefault
				: verb === 'activates'
					? 'party'
					: fallback;

	const out = [];
	let verb = null,
		pending = [];
	const flush = band => {
		for (const p of pending) out.push({ band, text: p });
		pending = [];
	};
	for (const part of splitTop(text || '')) {
		if (SPLIT_ATTACK.test(part)) {
			flush(defaultFor(verb));
			verb = 'attack';
			out.push({ band: 'enemy', text: part, attack: true });
			continue;
		}
		const m = SPLIT_VERB.exec(part);
		if (m) {
			flush(defaultFor(verb));
			verb = m[1].toLowerCase();
		}
		if (m && (verb === 'causes' || verb === 'inflicts')) {
			out.push({ band: 'enemy', text: part });
			continue;
		}
		pending.push(part);
		const r = SPLIT_RECIP.exec(part);
		if (r) flush(bandOf(r[1], sbTarget));
		else if (SPLIT_DUR.test(part) && (verb === 'attack' || verb === 'causes')) flush('enemy');
	}
	flush(defaultFor(verb));
	return out;
}

// Drop what the band now says: leading grants/causes, plain recipients.
function tidyClause(text) {
	const t = text.replace(/^(grants?|causes|inflicts)\s+/i, '').replace(PLAIN_RECIP, '');
	return t.charAt(0).toUpperCase() + t.slice(1);
}

// Every effect of a soul break in the sheet's order, each with its band (enemy, party,
// self): from the ability parser's card_effects when there are some, else by wording.
function collectEffects(sb) {
	const out = [];
	const grantedIn = {}; // status name -> band it was granted in
	let section = null; // the sheet section an item came from; null: the soul break's own row
	// card_sections only: the part's kind (status, follow_up, secondary) and the status
	// or row that leads to it (the Other tab's Source column)
	let origin = {};
	const place = (band, item) => {
		for (const m of item.text.matchAll(/\[([^\]]+)\]/g)) grantedIn[m[1]] ??= band;
		out.push({ ...item, band, section: item.def ? null : section, ...origin });
	};

	// A section without parser data: a definition goes where its status was granted;
	// anything else is sorted by its wording (classifyEffects).
	const placeByText = (name, label, text) => {
		const known = name && grantedIn[name];
		if (known && !SPLIT_ATTACK.test(text || '')) {
			place(known, { term: label, text, def: true });
			return;
		}
		const clauses = classifyEffects(text, sb.target);
		clauses.forEach((c, i) => {
			// label a named section once per band it lands in
			const first = clauses.findIndex(x => x.band === c.band) === i;
			place(c.band, { ...c, term: first ? label : null });
		});
	};

	if (sb.card_effects) {
		// From the ability parser (scripts/parsing/card_effects.py): bands from the game data.
		for (const e of sb.card_effects) {
			// a part without a term continues the section before it
			if (e.term && !e.def) section = e.term;
			origin = e.kind ? { kind: e.kind, source: e.source ?? null } : {};
			if (e.classify) placeByText(e.term, e.term, e.text);
			else place(e.band, { term: e.term, text: e.text, attack: !!e.attack, def: !!e.def });
		}
	} else {
		const data = sb.card_sections ?? sb.card_description ?? sb.description;
		for (const raw of Array.isArray(data) ? data : [data]) {
			const seg = typeof raw === 'string' ? { text: raw } : raw;
			const label =
				seg.name && seg.name !== 'Entry' ? [seg.name, seg.slot, seg.condition].filter(Boolean).join(' · ') : null;
			section = label;
			origin = seg.kind ? { kind: seg.kind, source: seg.source ?? null } : {};
			// a status's text is what it does, wherever it was granted
			if (seg.kind === 'status') place(grantedIn[seg.name] ?? 'self', { term: label, text: seg.text, def: true });
			else placeByText(seg.name, label, seg.text);
		}
	}

	return out;
}

// Statuses: status-defs.json (loadItems) gives each status its definition and how many
// soul breaks have it. A few (Damage Cap +10000, Instant ATB 1) are on hundreds: those
// are "common", and go last in their group.
let STATUS_DEFS = {};
const COMMON_STATUS = 25; // on this many soul breaks or more: common
const COUNTER_STATUS = /(Tracker|Status Level|\bLevel|\bUses)$/i; // internal counters

function statusInfo(name) {
	return STATUS_DEFS[name] ?? STATUS_DEFS[name.replace(/\s*\(\d+s\)$/, '')] ?? {};
}
const isCommon = name => (statusInfo(name).n ?? 0) >= COMMON_STATUS;
// Trailing condition on a clause: "if 3+ Fire allies", "after 1-2/3+ uses".
const COND_RE = /\s*\b((?:if|after|when|while|at|until|every)\b[^\]]*)$/i;

// "ATK +10% (25s) / ATK +20% (25s)" -> "ATK +10/20% (25s)": the tiers' shared start and end once.
function compactTiers(tiers) {
	if (tiers.length < 2) return tiers[0];
	let pre = 0,
		suf = 0;
	const a = tiers[0],
		short = Math.min(...tiers.map(t => t.length));
	while (pre < short && tiers.every(t => t[pre] === a[pre])) pre++;
	while (/[\d.]/.test(a[pre - 1] ?? '')) pre--; // don't split a number
	while (suf < short - pre && tiers.every(t => t[t.length - 1 - suf] === a[a.length - 1 - suf])) suf++;
	while (/[\d.]/.test(a[a.length - suf] ?? '')) suf--;
	if (!pre && !suf) return tiers.join(' / ');
	return a.slice(0, pre) + tiers.map(t => t.slice(pre, t.length - suf)).join('/') + a.slice(a.length - suf);
}

// A counter: every clause of its definition only keeps track of something or says when
// it's removed ("Keeps track of X level (0~2), removed if …"). Learning Mode's
// "Keeps track of …, increases damage dealt by 5/10/…%" does something, so it isn't.
const isCounterDef = def =>
	/^Keeps track\b/i.test(def) &&
	def.split(/,\s*/).every(c => /^(keeps track|removed)\b/i.test(c.trim()) || !/\S/.test(c));

const bareText = t => t.toLowerCase().replace(/\(\d+s\)|[^a-z0-9%+-]/g, '');

// Who in the party a clause reaches, when it isn't everyone. A fixed group (a job,
// a realm, a row, everyone but the user) is its own group on the card; a state
// ("allies with Attach Fire") is a condition on the party's line.
const JOB_NAMES =
	/^(black mage|white mage|red mage|summoner|sharpshooter|dragoon|witch|knight|dark knight|onion knight|monk|samurai|machinist|mage ii|ninja|thief|dancer|bard|spellblade|warrior|engineer|berserker|sage|geomancer|ranger|mystic knight|time mage|blue mage|paladin|gambler)$/i;
const ROMAN = /^(?:[IVX]+|KH|FFT|Type-0)$/;
function partySubset(text) {
	let m;
	if (/\bto all other allies\b/i.test(text)) return { group: 'Other allies' };
	if ((m = /\bto all allies in the (front|back) row\b/i.exec(text)))
		return { group: `${m[1][0].toUpperCase() + m[1].slice(1)} row` };
	if (
		(m = /\bto all allies with (?:an? )?\[?([^\],]+?)\]?(?=\s+(?:based|otherwise|if|after|for)\b|[,.;]|$)/i.exec(text))
	)
		return { cond: `if they have ${m[1]}` };
	if ((m = /\bto all ([\w-]+(?: [\w-]+){0,3}?) allies\b/i.exec(text)) && !/^(other|the)$/i.test(m[1])) {
		const q = m[1];
		if (JOB_NAMES.test(q)) return { group: `${q.replace(/\b\w/g, c => c.toUpperCase())}s` };
		return { group: `${ROMAN.test(q) ? `FF ${q}` : q} allies` };
	}
	return {};
}

// ---- The card's content: grouped by target ----
// Target groups hold only what the soul break itself does (its own row, plus an
// ADSB's Engaged row): statuses with what they do, heals and so on. An ability it
// leads to (a mode's Star Strike, an upgraded hero ability, a Dual Shift) isn't
// something the soul break does to anyone, so it sits under the status that causes
// it: the one whose definition names it, else the soul break's mode; failing both,
// in an Abilities group of its own.
const OWN_SECTIONS = /^Engaged\b/;

function targetContent(sb) {
	const effects = collectEffects(sb);
	const groups = new Map(); // who -> { rows }
	const group = who => groups.get(who) ?? groups.set(who, { rows: [] }).get(who);
	const rowOf = new Map(); // status name -> its row
	const defs = new Map(); // status name -> what it does (from the sheet's sections)
	const follows = new Map(); // section -> { name, atk, bits }
	const tiered = new Set();
	const tierModes = new Set(); // the tier's generic mode: implied, so not shown
	const tierRows = new Map(); // ... unless something hangs off it: name -> its row
	// name -> the status or row that leads to it: the card data's sections, plus
	// card_links for statuses that only lead on (granted by a follow-up or a command)
	const sourceOf = new Map(Object.entries(sb.card_links ?? {}));
	const entries = []; // the soul break's own attacks
	const single = isSingleAlly(sb.target);

	for (const e of effects) {
		if (e.def) {
			const name = (e.term || '').split(' · ').find(x => STATUS_DEFS[x] || /\S/.test(x)) ?? e.term;
			if (name && !defs.has(name)) defs.set(name, e.text);
			if (name && e.source && !sourceOf.has(name)) sourceOf.set(name, e.source);
			continue;
		}
		const atk = e.attack ? parseAttack(e.text) : null;
		// an ADSB's attack row (kind "attack") is the soul break's own attack
		const section = e.section && !OWN_SECTIONS.test(e.section) && e.kind !== 'attack' ? e.section : null;
		if (section) {
			if (/^Attack$/i.test(section)) continue; // the plain Attack command
			let f = follows.get(section);
			if (!f) {
				follows.set(section, (f = { name: section, atk: null, bits: [], kind: e.kind, source: e.source }));
				if (e.source) sourceOf.set(section, e.source);
			}
			if (atk && !f.atk) f.atk = atk;
			else if (f.atk && !atk && /^ranged\b/i.test(e.text.trim())) {
				f.atk.ranged = true; // "…capped at 99,999, ranged."
				const t = e.text.trim().replace(/^ranged\b\s*[,.;]?\s*/i, '');
				if (t) f.bits.push(t);
			} else if (e.text.trim()) f.bits.push(e.text.trim());
			continue;
		}
		if (atk) {
			entries.push(atk);
			continue;
		}

		// A single-ally soul break's "to the target" is that ally, whatever band it came with.
		const band = single && /\bto the target\b/i.test(e.text) ? 'ally' : e.band;
		const names =
			e.text
				.replace(/\]\s*\/\s*\[/g, ' / ')
				.match(/\[[^\]]+\]/g)
				?.map(n => n.slice(1, -1)) ?? [];
		const subset = band === 'party' ? partySubset(e.text) : {};
		const who = subset.group ? `${band}:${subset.group}` : band;
		if (!names.length) {
			if (!/\S/.test(e.text)) continue;
			// an unnamed enemy clause right after an attack ("ignores DEF") describes it;
			// anything else (Y'shtola's "activates XIV Chain") is an effect of its own
			if (entries.length && !groups.size && band === 'enemy') {
				const last = entries[entries.length - 1];
				last.rest = [last.rest, tidyClause(e.text)].filter(Boolean).join(', ');
				continue;
			}
			group(who).rows.push({ text: tidyClause(e.text) });
			continue;
		}
		const after = e.text.slice(e.text.lastIndexOf(']') + 1);
		const cond = [subset.cond, COND_RE.exec(after)?.[1]].filter(Boolean).join(', ') || undefined;
		for (const name of names) {
			const tiers = name.split(' / ');
			if (tiers.length > 1) {
				const compact = compactTiers(tiers);
				if (group(who).rows.some(r => r.name === compact)) continue;
				for (const t of tiers) tiered.add(t);
				group(who).rows.push({ name: compact, cond });
				continue;
			}
			if (tiered.has(name) || rowOf.has(name)) continue;
			if (isCommon(name) && /\bMode$/.test(name)) {
				// Master Mode, Zenith Mode…
				tierModes.add(name);
				const row = { name, cond, follows: [], common: true, tierMode: true };
				tierRows.set(name, row);
				group(who).rows.push(row);
				continue;
			}
			const row = { name, cond, follows: [], common: isCommon(name) };
			rowOf.set(name, row);
			group(who).rows.push(row);
		}
	}

	// What each status does: the sheet's section, else status.csv. Drop what only
	// restates the name, and counters; trim the boilerplate from the rest.
	for (const g of groups.values()) {
		g.rows = g.rows.filter(r => {
			if (!r.name || r.text) return true;
			let def = r.common ? null : (defs.get(r.name) ?? statusInfo(r.name).d); // everyone knows Instant ATB 1
			if (def && bareText(r.name).includes(bareText(def))) def = null;
			if (def && isCounterDef(def)) return false;
			if (!def && COUNTER_STATUS.test(r.name)) return false;
			r.def = def ? trimDef(r.name, def) || null : null;
			r.follows ??= [];
			return true;
		});
	}

	// Each ability under the status that causes it.
	const rows = [...groups.values()].flatMap(g => g.rows).filter(r => r.follows);
	const bare = n =>
		n
			.replace(/\+$/, '')
			.replace(/\s*\(.*\)$/, '')
			.toLowerCase();
	// Failing a status that names it, an ability belongs to the character's own mode:
	// a mode named for them ("Zenith Mode: Laguna (Ice)", "Dual Awoken Bard Mode I
	// (Edward)"), else its own group named for the tier's mode ("Synchro Mode"). Any
	// other mode (Palom's Tri-Element Mode III) is a status like the rest.
	const who = (sb.character || '').split(' (')[0];
	const mode = who && rows.find(r => r.def && /\bMode\b/.test(r.name) && r.name.includes(who));
	// What a follow-up re-grants that the card already shows isn't news.
	const shown = { shown: new Set([...rowOf.keys(), ...tiered, ...tierModes]), modes: tierModes };
	const own = (sb.effects || '').toLowerCase();
	const shared = !sb.character || /^[-–—]$/.test(sb.character.trim());
	const orphans = [];
	// With card_sections, the sheet says where each follow-up comes from: the Other
	// tab's Source. Walk up from it to the nearest status on the card; a tier mode
	// counts (it's shown once something hangs off it). A chain that ends at the soul
	// break's own extra row (Dual Shift) or a follow-up's own status goes with that
	// row, among the abilities.
	const placed = new Map(); // a command or row's name -> the row it went under (null: abilities)
	const sourced = f => {
		const seen = new Set();
		for (let s = f.source; s && !seen.has(s); s = sourceOf.get(s)) {
			seen.add(s);
			if (rowOf.has(s)) return rowOf.get(s);
			if (tierRows.has(s)) return tierRows.get(s);
			if (placed.has(s)) return placed.get(s);
		}
		return null;
	};
	// the soul break's own commands and rows first, so what they lead to can follow them
	const merged = mergeFollows([...follows.values()], shown);
	const byKind = f => (f.kind === 'follow_up' ? 1 : 0);
	for (const f of [...merged].sort((a, b) => byKind(a) - byKind(b))) {
		if (!f.atk && !f.said) continue;
		if (f.kind === 'follow_up') {
			const parent = sourced(f);
			if (parent) parent.follows.push(f);
			else orphans.push(f);
			continue;
		}
		if (f.kind === 'command' || f.kind === 'secondary') {
			// the soul break's own command or other row (Synchro commands, Desperado+, Dual
			// Shift): under the status that names it, else the character's mode, else with
			// the tier mode's abilities
			const parent = rows.find(r => r.def?.toLowerCase().includes(bare(f.name))) ?? mode;
			for (const n of f.names ?? [f.name]) placed.set(n, parent ?? null);
			if (parent) parent.follows.push(f);
			else orphans.push(f);
			continue;
		}
		const parent = rows.find(r => r.def?.toLowerCase().includes(bare(f.name))) ?? mode;
		if (parent) {
			parent.follows.push(f);
			continue;
		}
		// A shared soul break's sheet section lists every shared ability: there, one
		// that no status, tier mode or its own text leads to isn't this soul break's.
		// Anywhere else it is (a Buster's Break Arte, a TASB's Weapon Skill, a DASB's
		// Dual Shift when the sheet doesn't bracket the mode that leads to it).
		const names = f.name.split(' / ');
		if (!shared || tierModes.size || names.some(n => own.includes(bare(n)))) orphans.push(f);
	}
	// a tier mode with nothing under it stays implied
	for (const g of groups.values()) g.rows = g.rows.filter(r => !r.tierMode || r.follows.length);
	// the soul break's own commands (Desperado+) before what triggers by itself (Spirit Attack)
	const ownFirst = f => (f.kind === 'command' || f.kind === 'secondary' ? 0 : 1);
	for (const r of rows) r.follows.sort((a, b) => ownFirst(a) - ownFirst(b));
	orphans.sort((a, b) => ownFirst(a) - ownFirst(b));
	const shownModes = [...tierRows.values()].filter(r => r.follows.length).map(r => r.name);
	const label = [...tierModes].find(m => !shownModes.includes(m));
	return { entries, groups, orphans, mode, orphanLabel: label ?? 'Abilities' };
}

// Follow-ups that say exactly the same thing (Crystal Force I and II) are one line,
// named "Crystal Force I/II". Each gets `said`: its effects as plain text.
function mergeFollows(list, shown) {
	const out = [];
	for (const f of list) {
		f.said = followText(f.bits, shown); // shown: { shown, modes }
		const key = [
			f.atk && sheetAttack(f.atk),
			[...f.bits.join(' ').matchAll(/\[([^\]]+)\]/g)]
				.map(m => m[1])
				.sort()
				.join('|'),
		].join('#');
		const twin = out.find(o => o.key === key && (o.atk || o.said));
		if (twin) {
			twin.names.push(f.name);
			continue;
		}
		out.push({ ...f, key, names: [f.name] });
	}
	for (const f of out) f.name = joinNames(f.names);
	return out;
}

// ["Crystal Force I", "Crystal Force II"] -> "Crystal Force I/II": shared leading words once.
function joinNames(names) {
	if (names.length < 2) return names[0];
	const words = names.map(n => n.split(' '));
	let pre = 0;
	while (words.every(w => pre < w.length - 1 && w[pre] === words[0][pre])) pre++;
	return [...words[0].slice(0, pre), words.map(w => w.slice(pre).join(' ')).join('/')].join(' ');
}

// A follow-up's effects as one plain line. The tier's mode is hidden here as everywhere.
// A follow-up that grants every status the soul break itself grants (Edgar's Break
// Arte) says so in a few words instead of listing them again; one that re-grants only
// some keeps their names, since the reader can't tell which ones.
function followText(bits, { shown, modes }) {
	let t = bits.join(', ');
	const named = new Set([...t.matchAll(/\[([^\]]+)\]/g)].map(m => m[1]));
	const all = shown.size > 0 && [...shown].every(n => named.has(n));
	const drop = all ? shown : modes;
	let dropped = false;
	t = t.replace(STATUS_LIST, list => {
		const units = list.split(/(?<=\])\s*(?:,\s*(?:and\s+)?|and\s+)(?=\[)/);
		const keep = units.filter(u => !(u.match(/\[([^\]]+)\]/g) ?? []).every(n => drop.has(n.slice(1, -1))));
		if (all && keep.length < units.length) dropped = true;
		return keep.length < 2 ? keep.join('') : `${keep.slice(0, -1).join(', ')} and ${keep[keep.length - 1]}`;
	});
	// a verb left with nothing to grant goes too, with its recipient
	t = t.replace(/\b(?:grants?|causes|inflicts)\s+(?:to [^.,;]*)?(?=\s*(?:[.,;]|$))/gi, '');
	t = t
		.replace(/\s+([.,;])/g, '$1')
		.replace(/([.,;])(?:\s*[.,;])+/g, '$1')
		.replace(/^[\s.,;]+|[\s,;]+$/g, '');
	t = t.replace(/(^|[,.;]\s*)(?:grants?|causes|inflicts)\s+/gi, '$1');
	// "to the user" says nothing when everything goes to the user; with two recipients
	// (Crystal Force: Dragoon allies, then the user) each is kept
	const recips = new Set(
		[...t.matchAll(/\bto ((?:the )?user|self|(?:the )?party|all [^,.;]+?|the targets?)(?=\s*(?:[,.;]|$))/gi)].map(m =>
			m[1].toLowerCase(),
		),
	);
	if (recips.size === 1 && PLAIN_RECIP.test(` to ${[...recips][0]}`))
		t = t.replace(new RegExp(PLAIN_RECIP.source, 'gi'), '');
	if (dropped) t = ["re-grants all of the soul break's statuses", t].filter(x => /[a-z0-9]/i.test(x)).join(', ');
	return tidyText(t);
}
// A run of statuses: "[A], [B]/[C] and [D]" (a slash joins the tiers of one status).
const STATUS_LIST = /\[[^\]]+\](?:(?:\s*\/\s*|\s*,\s*(?:and\s+)?|\s+and\s+)\[[^\]]+\])*/g;

// Shorter wording that changes nothing: tiered status lists once ("Attach Fire/Ice/Holy"),
// every attack in the sheet's digits, all nine elements as "All elemental".
const NINE_LIST = /\bFire, Ice, Lightning, Earth, Wind, Water, Holy, Dark,? and Poison\b/g;
const ATTACK_ANY = new RegExp(
	`\\b(?:${Object.keys(NUMBER_WORDS).join('|')}|\\d+(?:/\\d+)*)\\s+[\\w\\s/-]*?attacks?\\s*\\([^)]*\\)(?:\\s*capped at \\d[\\d,/]*\\d)?`,
	'gi',
);
function tidyText(t) {
	if (!t) return t;
	t = t.replace(/\[[^\]]+\](?:\s*\/\s*\[[^\]]+\])+/g, m =>
		compactTiers(m.match(/\[([^\]]+)\]/g).map(x => x.slice(1, -1))),
	);
	t = t.replace(ATTACK_ANY, m => {
		const a = parseAttack(m);
		return a ? compactAttack({ ...a, rest: '' }) : m;
	});
	t = t.replace(NINE_LIST, 'all elemental');
	return t.charAt(0).toUpperCase() + t.slice(1);
}

// Whole clauses of a definition or effect, each with the punctuation that followed it:
// "Increases X by 20%, cast speed x1.10, …" -> ["Increases X by 20%,", "cast speed x1.10,", …].
// Splits at ", " and ". " outside brackets and parentheses.
function clausesOf(text) {
	if (!text) return [];
	const out = [];
	let depth = 0,
		cur = '';
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if ('([{'.includes(c)) depth++;
		else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
		cur += c;
		if (!depth && (c === ',' || c === '.' || c === ';') && text[i + 1] === ' ') {
			out.push(cur.trim());
			cur = '';
		}
	}
	if (cur.trim()) out.push(cur.trim());
	// a piece under three words is a list item ("BLK, WHT, BLU, SUM or NIN attacks…"),
	// not a clause: it joins the next one
	const merged = [];
	let held = '';
	for (const c of out) {
		if (c.split(/\s+/).length < 3 && c.endsWith(',')) {
			held += `${c} `;
			continue;
		}
		merged.push(held + c);
		held = '';
	}
	if (held) merged.push(held.trim());
	return merged;
}

// A definition without the parts that only matter to the game's bookkeeping:
// "removed if user hasn't Master Mode" (the mode's own condition), a leading
// "Keeps track of X level," when something follows, and the status's own name
// before "level".
function trimDef(name, def) {
	const esc = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	let d = def.trim().replace(/\.$/, '');
	d = d.replace(
		/,?\s*removed if (?:the )?(?:user|character) (?:hasn't|has not|doesn't have|does not have) \[?[^\],.]+\]?(?=\s*(?:[,.]|$))/gi,
		'',
	);
	d = d.replace(/^Keeps track of [^,]+,\s*(?=\S)/i, '');
	d = d.replace(new RegExp(`${esc(name)}\\s+level\\b`, 'g'), 'level');
	return tidyText(d.trim());
}

// An attack the way the sheet words it, with digits: "7 ranged hits (0.90 each)
// capped at 19,999", "1 hit (8.00 or 26.50)", "4/6/8 hits (0.90 each)".
function sheetAttack(atk) {
	const kind = [atk.kind === 'group' ? 'group' : atk.kind === 'random' ? 'random' : '', atk.ranged ? 'ranged' : '']
		.filter(Boolean)
		.join(' ');
	const hits = `${atk.hits} ${kind ? `${kind} ` : ''}${atk.hits === 1 ? 'hit' : 'hits'}`;
	const mult = atk.hits === 1 ? atk.mult : `${atk.mult} each`;
	return `${hits} (${mult})${atk.cap ? ` capped at ${atk.cap}` : ''}${atk.rest ? `. ${atk.rest}` : ''}`;
}
// An attack in the fewest words: hits × multiplier, then what kind ("7×0.90 ranged",
// "1×(8.00 or 26.50)", "4/6/8×0.90 AoE"), and the cap only when it's out of the
// ordinary (above 19,999: "1×8.00 ranged, cap 99,999").
function compactAttack(atk) {
	const mult = / or /.test(atk.mult) ? `(${atk.mult})` : atk.mult;
	const kind = [atk.kind === 'group' ? 'AoE' : atk.kind === 'random' ? 'random' : '', atk.ranged ? 'ranged' : '']
		.filter(Boolean)
		.join(' ');
	const cap = atk.cap?.split('/').some(n => +n.replace(/,/g, '') > 19999) ? `, cap ${atk.cap}` : '';
	return `${atk.hits}×${mult}${kind ? ` ${kind}` : ''}${cap}${atk.rest ? `. ${atk.rest}` : ''}`;
}
// Display text: brackets off, and a break opportunity after each slash so a long
// "Attach Fire/Ice/Lightning/…" can wrap instead of jumping whole to the next line.
const plainText = t => t.replace(/\[([^\]]+)\]/g, '$1').replace(/\/(?=[^\s/]{3})/g, '/\u200B');
// a slash list in a name ("Attach Fire/Ice/…/Poison") may wrap after any slash
// (not before a short part: "Crystal Force I/II" stays whole)
const slashBreaks = t => t.replace(/\/(?=[^\s/]{3})/g, '/\u200B');

// "Zenith Mode: Laguna (Ice)" -> "Zenith Mode (Ice)", "Dual Awoken Bard Mode I (Edward)"
// -> "Dual Awoken Bard Mode I": the card's header already names the character.
function withoutCharacter(name, character) {
	if (!character || /^[-–—]$/.test(character.trim())) return name;
	const esc = t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	for (const who of new Set([character, character.split(' (')[0]])) {
		const w = esc(who);
		const out = name
			.replace(new RegExp(`:\\s*${w}(?=\\s*\\(|$)`), '') // "Star Strike: Gordon", "Zenith Mode: Laguna (Ice)"
			.replace(new RegExp(`\\s*\\(${w}(?:\\s+[IVX]+)?\\)$`), '') // "… Mode I (Edward)", "… (Guy II)"
			.trim();
		if (out && out !== name) return out;
	}
	return name;
}

// Element marks in the game's order, NE last; all nine elements are one "Prismatic" mark.
const NINE_ELEMENTS = ['Fire', 'Ice', 'Lightning', 'Earth', 'Wind', 'Water', 'Holy', 'Dark', 'Poison'];
const PRISMATIC_DOT = `conic-gradient(${NINE_ELEMENTS.map(e => ELEMENT_COLORS[e]).join(', ')}, ${ELEMENT_COLORS.Fire})`;
const ELEMENT_ORDER = [...NINE_ELEMENTS, 'NE'];
function elementMarks(elements) {
	elements = [...new Set(elements)]; // some rows repeat NE per element
	const rank = e => (i => (i < 0 ? 99 : i))(ELEMENT_ORDER.indexOf(e));
	elements.sort((a, b) => rank(a) - rank(b));
	const prismatic = NINE_ELEMENTS.every(e => elements.includes(e));
	const shown = prismatic ? ['Prismatic', ...elements.filter(e => !NINE_ELEMENTS.includes(e))] : elements;
	const box = el('span', 'elems');
	for (const e of shown) {
		const mark = el('span', 'elem', e);
		mark.title = e;
		mark.style.setProperty('--chip', e === 'Prismatic' ? PRISMATIC_DOT : ELEMENT_COLORS[e] || ELEMENT_COLORS.NE);
		box.append(mark);
	}
	return box;
}

// Groups read Self, the targeted ally, the party, its subsets, enemies. A group of
// nothing but well-known statuses (Wedge's Self: Instant ATB 1) goes after the rest.
const GROUP_RANK = { self: 0, ally: 1, party: 2, enemy: 4 };
const groupRank = who => (who.includes(':') ? 3 : (GROUP_RANK[who] ?? 5));

// a group's label
const WHO = { enemy: 'Enemy', party: 'Party', self: 'Self', ally: 'Ally' };

// What's dropped first when the names don't fit. Each line has a kind:
//   mode      the character's own mode (Zenith Mode: Laguna (Ice))
//   status    any other status that has a definition
//   named     statuses that say what they do in their name, sharing a line
//   text      an effect with no status name ("Activates XIV Chain…", a heal)
//   common    well-known statuses (Instant ATB 1, Damage Cap +10000)
// and a band: self, ally, party, subset (Dragoons, Front row…), enemy. A line takes the
// rank of the first entry it matches (a kind, or "band:kind"); the last rank drops first.
// A common status given to a party subset ("Warrior I: 200% ATB 1") says who gets it, so
// it outranks the other common ones.
const CARD_PRIORITY = ['mode', 'status', 'text', 'named', 'subset:common', 'common'];

function priorityRank(item) {
	const { kind, band } = item.dataset;
	const i = CARD_PRIORITY.findIndex(e => e === kind || e === `${band}:${kind}`);
	return i < 0 ? CARD_PRIORITY.length : i;
}

// Fitting: after the fonts load, drop the least important names until the card fits
// (an "…" after the last name says there's more; the page has it all), or, with room
// to spare, set the names larger.
// biome-ignore lint/correctness/noUnusedVariables: called by card.html and gallery.html
function finishCard(card) {
	const box = card.querySelector('.who-list');
	const items = [...box.querySelectorAll('.item')];
	if (!items.length) return;
	const overflow = () => box.scrollHeight - box.clientHeight > 0.5;
	const rank = new Map(items.map(it => [it, priorityRank(it)]));

	// Labels: "Warrior I allies" taller than one line drops "allies".
	const lh = parseFloat(getComputedStyle(box.querySelector('.who')).lineHeight);
	for (const label of box.querySelectorAll('.who-label')) {
		if (!/\sallies$/.test(label.textContent)) continue;
		const r = document.createRange();
		r.selectNodeContents(label);
		if (Math.round(r.getBoundingClientRect().height / lh) > 1) {
			label.title = label.textContent;
			label.textContent = label.textContent.replace(/\sallies$/, '');
		}
	}

	// an effect with no name shows its text (its clauses, in full)
	for (const it of items) {
		const d = it.querySelector(':scope > .def.full');
		if (!d || !it.clauses?.length) continue;
		const k = it.clauses.length,
			cs = it.clauses;
		// clauses keep their own punctuation; one that has none (an attack) gets a period
		d.textContent = cs
			.map((c, i) => (i < k - 1 && !/[,.;:]$/.test(c) ? `${c}.` : c))
			.join(' ')
			.replace(/[,;]$/, '');
	}
	// A group hides when all its items are dropped; its last shown item is .sep-last (no
	// comma after it, card.css). When anything is dropped, the last shown item on the card
	// is .ends-more (an "…" after it). Set whenever the fitting changes what's shown, so
	// both are in place when it measures.
	const syncGroups = () => {
		for (const g of box.querySelectorAll('.who')) {
			const all = [...g.querySelectorAll('.item')],
				shown = all.filter(i => i.style.display !== 'none');
			g.style.display = shown.length ? '' : 'none';
			for (const i of all) i.classList.remove('sep-last', 'ends-more');
			shown.at(-1)?.classList.add('sep-last');
		}
		const shown = items.filter(i => i.style.display !== 'none');
		if (shown.length < items.length) shown.at(-1)?.classList.add('ends-more');
	};

	const fit = () => {
		items.forEach(it => {
			it.style.display = '';
		});
		syncGroups();
		const dropOrder = [...items].reverse().sort((a, b) => rank.get(b) - rank.get(a));
		let hidden = 0;
		while (overflow()) {
			const it = dropOrder.find(i => i.style.display !== 'none');
			if (!it || items.filter(i => i.style.display !== 'none').length === 1) break;
			it.style.display = 'none';
			hidden++;
			syncGroups();
		}
		// put back what fits again, most important first
		for (const it of dropOrder.filter(i => i.style.display === 'none').reverse()) {
			it.style.display = '';
			syncGroups();
			if (overflow()) {
				it.style.display = 'none';
				syncGroups();
			} else hidden--;
		}
		return hidden;
	};

	let hidden = fit();
	// a card with room to spare sets its names larger, up to 125%: the largest size (in 5%
	// steps) at which nothing is dropped. (--k scales the body and labels.)
	if (!hidden) {
		for (let k = 1.25; k > 1.001; k -= 0.05) {
			card.style.setProperty('--k', k.toFixed(2));
			if (!fit()) break;
			card.style.removeProperty('--k');
		}
		hidden = fit();
	}
}

// biome-ignore lint/correctness/noUnusedVariables: called by card.html and gallery.html
async function loadItems() {
	const [data, defs] = await Promise.all([
		fetch('/data/json/all.json').then(r => r.json()),
		fetch('/card/status-defs.json').then(r => r.json()),
	]);
	STATUS_DEFS = defs;
	return data.items;
}
