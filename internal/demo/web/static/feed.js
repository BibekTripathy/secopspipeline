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

  showEmpty();
  var es = new EventSource('/demo/events');
  es.onopen = function () { setConn('Live'); };
  es.onerror = function () { setConn('Reconnecting…'); };
  es.addEventListener('message', function (e) {
    var ev;
    try { ev = JSON.parse(e.data); } catch (err) { return; }
    if (valid(ev)) { add(ev); }
  });
  es.addEventListener('reset', function () {
    while (list.firstChild) { list.removeChild(list.firstChild); }
    showEmpty();
    if (note) { note.textContent = 'The demo was just reset.'; }
  });
  setInterval(refresh, 5000);
}());
