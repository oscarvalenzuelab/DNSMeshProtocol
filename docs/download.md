---
title: Download
layout: marketing
nav_order: 2
---
<style>
  .dl h1 { margin-bottom: 1rem; }
  .dl p { max-width: 40rem; margin-block: 0.75rem; color: var(--body); }
  .dl .dl-version { color: var(--ink); font-weight: 600; margin-block: 1.5rem 1rem; }
  .dl .dl-list { list-style: none; max-width: 40rem; }
  .dl .dl-item { padding-block: 0.75rem; border-top: 1px solid var(--line); }
  .dl .dl-size { color: var(--muted); margin-inline-start: 0.75rem; font-size: 0.9rem; }
  .dl .dl-note { margin-block: 0.5rem 0; font-size: 0.95rem; }
  .dl .dl-note strong { color: var(--ink); }
</style>
<div class="dl">
<h1>Download DNS Mesh</h1>
<p>This is early software. Don't trust it with anything that matters yet.</p>
<p>The macOS and Windows builds are not signed with a publisher certificate, so your system will warn you the first time you open one. That warning is accurate. On a Mac, right-click the app and choose <strong>Open</strong>, then confirm. On Windows, choose <strong>More info</strong>, then <strong>Run anyway</strong>.</p>
{% if site.data.downloads.platforms %}
<p class="dl-version">{% if site.data.downloads.version %}Version {{ site.data.downloads.version }}{% endif %}{% if site.data.downloads.version and site.data.downloads.released %}, {% endif %}{% if site.data.downloads.released %}built {{ site.data.downloads.released | date: "%-d %B %Y" }}{% endif %}{% if site.data.downloads.version or site.data.downloads.released %}. {% endif %}{% if site.data.downloads.release_url %}<a href="{{ site.data.downloads.release_url }}">Release notes</a>{% endif %}</p>
<ul class="dl-list">
{% for p in site.data.downloads.platforms %}
  <li class="dl-item">
    <a class="btn-primary" href="{{ p.url }}">{{ p.label }}</a><span class="dl-size">{{ p.size_mb }} MB</span>
    {% if p.id == "android" %}<p class="dl-note"><strong>Experimental.</strong> It may not work on your phone. The app is signed with Android's debug key, so you have to sideload it. Whether DMP's DNS traffic works inside Android's network sandbox is still being validated.</p>{% endif %}
  </li>
{% endfor %}
</ul>
<p>Per-platform detail is in the <a href="{{ site.baseurl }}/guide/clients">clients guide</a>.</p>
{% else %}
<p>The download list isn't available on this page right now. Get the latest build from <a href="https://github.com/oscarvalenzuelab/dnsmesh-app/releases/latest">https://github.com/oscarvalenzuelab/dnsmesh-app/releases/latest</a>.</p>
{% endif %}
</div>
