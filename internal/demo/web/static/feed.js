(function () {
  'use strict';

  var MAX_ITEMS = 20;
  var TYPES = ['released', 'blocked', 'held', 'approved', 'rejected', 'expired'];
  var list = document.getElementById('feed');
  var conn = document.getElementById('feed-conn');
  var note = document.getElementById('feed-note');
  if (!list || !window.EventSource) { return; }

  // Rule id -> human label, from the static server-rendered map.
  var labels = {};
  var dl = document.getElementById('rule-labels');
  if (dl) {
    var dts = dl.getElementsByTagName('dt');
    var dds = dl.getElementsByTagName('dd');
    for (var i = 0; i < dts.length && i < dds.length; i++) {
      labels[dts[i].textContent] = dds[i].textContent;
    }
  }

  var empty = document.createElement('li');
  empty.className = 'feed-empty muted';
  empty.textContent = 'Nothing yet. Push something with the commands below.';

  function showEmpty() { if (!list.firstChild) { list.appendChild(empty); } }

  function label(id) {
    return Object.prototype.hasOwnProperty.call(labels, id) ? labels[id] : id;
  }

  function ruleText(rules) {
    if (!rules.length) { return ''; }
    var s = label(rules[0]);
    if (rules.length > 1) { s += ' and ' + (rules.length - 1) + ' more'; }
    return s;
  }

  function describe(ev) {
    var r = ruleText(ev.rules);
    switch (ev.type) {
      case 'released': return r ? r + ' · released' : 'A push was released';
      case 'blocked': return (r || 'A push') + ' · blocked';
      case 'held': return (r || 'A push') + ' · held for review';
      default: return 'A held push was ' + ev.type + (r ? ' · ' + r : '');
    }
  }

  function valid(ev) {
    if (!ev || typeof ev !== 'object' || TYPES.indexOf(ev.type) < 0) { return false; }
    if (!Array.isArray(ev.rules) || !ev.rules.every(function (r) { return typeof r === 'string'; })) { return false; }
    if (!ev.severity || typeof ev.severity !== 'object' || Array.isArray(ev.severity)) { return false; }
    for (var k in ev.severity) {
      if (Object.prototype.hasOwnProperty.call(ev.severity, k) && typeof ev.severity[k] !== 'number') { return false; }
    }
    return typeof ev.time === 'string' && !isNaN(Date.parse(ev.time));
  }

  function ago(iso) {
    var s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
    if (s < 2) { return 'just now'; }
    if (s < 60) { return s + 's ago'; }
    if (s < 3600) { return Math.floor(s / 60) + ' min ago'; }
    if (s < 86400) { return Math.floor(s / 3600) + ' h ago'; }
    return Math.floor(s / 86400) + ' d ago';
  }

  function refresh() {
    var ts = list.getElementsByTagName('time');
    for (var i = 0; i < ts.length; i++) { ts[i].textContent = ago(ts[i].getAttribute('datetime')); }
  }

  function add(ev) {
    if (empty.parentNode) { list.removeChild(empty); }
    if (note) { note.textContent = ''; }
    var li = document.createElement('li');
    li.className = 'feed-item feed-new feed-' + ev.type;
    var text = document.createElement('span');
    text.className = 'feed-text';
    text.textContent = describe(ev);
    var t = document.createElement('time');
    t.setAttribute('datetime', ev.time);
    t.textContent = ago(ev.time);
    li.appendChild(text);
    li.appendChild(document.createTextNode(' · '));
    li.appendChild(t);
    list.insertBefore(li, list.firstChild);
    while (list.children.length > MAX_ITEMS) { list.removeChild(list.lastChild); }
  }

  function setConn(text) { if (conn) { conn.textContent = text; } }

  // EventSource retries a network error or a stream that ended by itself, but
  // fails for good (readyState CLOSED) on a response that is not 200 with
  // text/event-stream: the 503 of a full feed, or a 502/503/530 from a proxy
  // while the gateway restarts. Then this script makes a new EventSource after
  // a delay: data-retry-ms (set by the server for tests) or 30 s, plus up to a
  // third as jitter so that clients do not all return at once.
  var base = parseInt(list.getAttribute('data-retry-ms'), 10);
  if (!(base > 0)) { base = 30000; }
  var timer = null;
  var manual = false; // this instance replaces a failed one

  function connect() {
    timer = null;
    var cur = new EventSource('/demo/events');
    cur.onopen = function () {
      setConn('Live');
      if (manual) {
        // A new EventSource cannot send Last-Event-ID, so the server replays
        // its last events again. Start from an empty list so none doubles up.
        manual = false;
        while (list.firstChild) { list.removeChild(list.firstChild); }
        showEmpty();
      }
    };
    cur.onerror = function () {
      if (cur.readyState !== EventSource.CLOSED) { setConn('Reconnecting…'); return; }
      cur.close();
      if (timer !== null) { return; }
      var delay = base + Math.random() * base / 3;
      setConn('Live feed unavailable; retrying in ' + Math.max(1, Math.round(delay / 1000)) + 's');
      manual = true;
      timer = setTimeout(connect, delay);
    };
    cur.addEventListener('message', function (e) {
      var ev;
      try { ev = JSON.parse(e.data); } catch (err) { return; }
      if (valid(ev)) { add(ev); }
    });
    cur.addEventListener('reset', function () {
      while (list.firstChild) { list.removeChild(list.firstChild); }
      showEmpty();
      if (note) { note.textContent = 'The demo was just reset.'; }
    });
  }

  showEmpty();
  connect();
  setInterval(refresh, 5000);
}());
