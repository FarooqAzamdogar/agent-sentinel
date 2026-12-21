/* agent-sentinel site script: theme toggle, the menu, tabs, copy buttons,
   current-section marker, reading progress, back to top, code-block fades,
   the tools filter, the live strip, and the motion: what rises in as it is
   scrolled to and the checkpoint in the hero, with their pause control. No
   dependencies. The page works without it, and is then complete and still.
   On the home page only a click on "Load GitHub stats" can start the two
   GET requests to api.github.com for the repository and its latest test run.
   This tab reuses answers less than ten minutes old (sessionStorage). Only after
   the visitor clicks "Show my weather" does it ask the browser for their
   location, and it sends it, rounded to two decimals (about 1 km), in one GET
   request to api.open-meteo.com; the location is kept nowhere. Requests carry
   no cookies and no referrer, and give up after 8 seconds. The clocks read
   the device's own time. Nothing else is requested; on the 404 page, nothing.
   The page's CSP enforces Trusted Types, so this script must never use
   innerHTML, outerHTML, insertAdjacentHTML or document.write; it builds
   nodes with createElement and textContent. */
(function () {
  'use strict';

  var root = document.documentElement;
  var THEME_KEY = 'agent-sentinel-theme';
  var THEME_COLORS = { dark: '#0b0c14', light: '#f7f5f1' };

  // Runs in <head>, before first paint, so the stored theme applies at once.
  root.classList.add('js');

  function readStoredTheme() {
    try {
      var value = window.localStorage.getItem(THEME_KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch (err) {
      return null;
    }
  }

  function storeTheme(value) {
    try {
      window.localStorage.setItem(THEME_KEY, value);
    } catch (err) {
      /* Storage can be blocked. The choice then lasts for this page only. */
    }
  }

  function systemTheme() {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }

  function currentTheme() {
    var chosen = root.getAttribute('data-theme');
    return chosen === 'light' || chosen === 'dark' ? chosen : systemTheme();
  }

  // A chosen theme overrides the system one, so both theme-color metas must
  // carry its color. They sit above this script in <head>, so they exist now.
  function syncThemeColor(theme) {
    var metas = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 0; i < metas.length; i += 1) {
      metas[i].setAttribute('content', THEME_COLORS[theme]);
    }
  }

  var stored = readStoredTheme();
  if (stored) {
    root.setAttribute('data-theme', stored);
    syncThemeColor(stored);
  }

  // ---------- Motion: whether anything may move ----------
  //
  // html.motion is on while animations may run: the visitor has not asked for
  // reduced motion, and has not pressed "Pause animations" during this visit
  // (the choice is kept in sessionStorage). Without it every picture is whole
  // and still. motion-paused marks the visitor's pause, motion-hidden a hidden
  // tab, in which everything holds still.
  var MOTION_KEY = 'agent-sentinel-motion';
  var reducedMotion = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  var motion = {
    reduced: !!(reducedMotion && reducedMotion.matches),
    paused: readMotionPaused(),
    hidden: document.visibilityState === 'hidden'
  };

  function readMotionPaused() {
    try {
      return window.sessionStorage.getItem(MOTION_KEY) === 'paused';
    } catch (err) {
      return false;
    }
  }

  function storeMotionPaused(paused) {
    try {
      if (paused) {
        window.sessionStorage.setItem(MOTION_KEY, 'paused');
      } else {
        window.sessionStorage.removeItem(MOTION_KEY);
      }
    } catch (err) {
      /* Storage can be blocked. The choice then lasts for this page only. */
    }
  }

  function motionAllowed() {
    return !motion.reduced && !motion.paused;
  }

  function showMotionState() {
    root.classList.toggle('motion', motionAllowed());
    root.classList.toggle('motion-paused', motion.paused && !motion.reduced);
    root.classList.toggle('motion-hidden', motion.hidden);
  }

  // Before first paint too, so no picture is drawn still and then taken apart.
  showMotionState();

  function initTheme() {
    var button = document.querySelector('[data-theme-toggle]');
    if (!button) {
      return;
    }

    function describe() {
      var next = currentTheme() === 'dark' ? 'light' : 'dark';
      button.setAttribute('aria-label', 'Switch to ' + next + ' theme');
      button.setAttribute('title', 'Switch to ' + next + ' theme');
    }

    button.addEventListener('click', function () {
      var next = currentTheme() === 'dark' ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      storeTheme(next);
      syncThemeColor(next);
      describe();
    });

    if (window.matchMedia) {
      var query = window.matchMedia('(prefers-color-scheme: light)');
      if (query.addEventListener) {
        query.addEventListener('change', describe);
      }
    }

    describe();
  }

  function slice(list) {
    return Array.prototype.slice.call(list);
  }

  // Says something to screen readers, politely, through the page's status line.
  function announce(message) {
    var live = document.querySelector('[data-live]');
    if (!live) {
      return;
    }
    live.textContent = '';
    window.setTimeout(function () {
      live.textContent = message;
    }, 50);
  }

  // The menu. Below 70em the links are a full-screen sheet that the Menu
  // button opens; from there they are a row in the bar, and the last few sit
  // in a small menu under "More".
  function initMenu() {
    var button = document.querySelector('[data-menu-toggle]');
    var nav = document.getElementById('site-nav');
    if (!button || !nav) {
      return;
    }
    var header = button.closest('.site-header');
    var more = nav.querySelector('[data-more-toggle]');
    var moreItem = more ? more.parentNode : null;

    function isOpen() {
      return button.getAttribute('aria-expanded') === 'true';
    }

    // The button keeps its name, "Menu"; aria-expanded carries the state.
    // While the sheet is open the page behind it does not scroll.
    function setOpen(open) {
      nav.classList.toggle('is-open', open);
      root.classList.toggle('menu-open', open);
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
    }

    function moreIsOpen() {
      return !!more && more.getAttribute('aria-expanded') === 'true';
    }

    function setMore(open) {
      if (more) {
        moreItem.classList.toggle('is-open', open);
        more.setAttribute('aria-expanded', open ? 'true' : 'false');
      }
    }

    button.addEventListener('click', function () {
      var open = !isOpen();
      setOpen(open);
      if (open) {
        var first = nav.querySelector('a');
        if (first) {
          first.focus();
        }
      }
    });

    if (more) {
      more.addEventListener('click', function () {
        setMore(!moreIsOpen());
      });
    }

    nav.addEventListener('click', function (event) {
      if (event.target && event.target.closest && event.target.closest('a')) {
        setOpen(false);
        setMore(false);
      }
    });

    // A click or tap outside the small menu closes it.
    document.addEventListener('click', function (event) {
      if (moreIsOpen() && !moreItem.contains(event.target)) {
        setMore(false);
      }
    });

    // Focus that moves out of the header closes the sheet, so it never
    // covers the element that has focus; out of the small menu, that menu.
    document.addEventListener('focusin', function (event) {
      if (isOpen() && header && !header.contains(event.target)) {
        setOpen(false);
      }
      if (moreIsOpen() && !moreItem.contains(event.target)) {
        setMore(false);
      }
    });

    document.addEventListener('keydown', function (event) {
      if (event.key !== 'Escape') {
        return;
      }
      if (moreIsOpen()) {
        setMore(false);
        more.focus();
      } else if (isOpen()) {
        setOpen(false);
        button.focus();
      }
    });

    // The sheet only exists on narrow screens. Reset it when the window grows.
    if (window.matchMedia) {
      var wide = window.matchMedia('(min-width: 70em)');
      if (wide.addEventListener) {
        wide.addEventListener('change', function () {
          setOpen(false);
          setMore(false);
        });
      }
    }
  }

  function initTabs() {
    var groups = document.querySelectorAll('[data-tabs]');

    Array.prototype.forEach.call(groups, function (group) {
      var list = group.querySelector('[data-tablist]');
      var tabs = Array.prototype.slice.call(group.querySelectorAll('[data-tab]'));
      if (!list || !tabs.length) {
        return;
      }

      var panels = tabs.map(function (tab) {
        return document.getElementById(tab.getAttribute('data-tab'));
      });

      function select(index, moveFocus) {
        tabs.forEach(function (tab, i) {
          var selected = i === index;
          tab.setAttribute('aria-selected', selected ? 'true' : 'false');
          tab.setAttribute('tabindex', selected ? '0' : '-1');
          if (panels[i]) {
            panels[i].hidden = !selected;
          }
        });
        if (moveFocus) {
          tabs[index].focus();
        }
      }

      list.setAttribute('role', 'tablist');
      tabs.forEach(function (tab, i) {
        tab.setAttribute('role', 'tab');
        if (panels[i]) {
          tab.setAttribute('aria-controls', panels[i].id);
          panels[i].setAttribute('role', 'tabpanel');
          panels[i].setAttribute('aria-labelledby', tab.id);
        }

        tab.addEventListener('click', function () {
          select(i, false);
        });

        tab.addEventListener('keydown', function (event) {
          var next = null;
          if (event.key === 'ArrowRight') {
            next = (i + 1) % tabs.length;
          } else if (event.key === 'ArrowLeft') {
            next = (i - 1 + tabs.length) % tabs.length;
          } else if (event.key === 'Home') {
            next = 0;
          } else if (event.key === 'End') {
            next = tabs.length - 1;
          }
          if (next !== null) {
            event.preventDefault();
            select(next, true);
          }
        });
      });

      select(0, false);
    });
  }

  function legacyCopy(text) {
    return new Promise(function (resolve, reject) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'visually-hidden';
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand('copy');
      } catch (err) {
        ok = false;
      }
      document.body.removeChild(area);
      if (ok) {
        resolve();
      } else {
        reject(new Error('copy failed'));
      }
    });
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).catch(function () {
        return legacyCopy(text);
      });
    }
    return legacyCopy(text);
  }

  function initCopy() {
    var buttons = document.querySelectorAll('[data-copy]');

    Array.prototype.forEach.call(buttons, function (button) {
      var block = button.closest('.code');
      var code = block ? block.querySelector('pre code') : null;
      var label = button.querySelector('[data-copy-label]');
      var timer = null;
      if (!code || !label) {
        return;
      }

      button.addEventListener('click', function () {
        copyText(code.textContent.replace(/\s+$/, '')).then(
          function () {
            label.textContent = 'Copied';
            button.classList.add('is-copied');
            announce('Copied to clipboard.');
            window.clearTimeout(timer);
            timer = window.setTimeout(function () {
              label.textContent = 'Copy';
              button.classList.remove('is-copied');
            }, 2000);
          },
          function () {
            announce('Copy failed. Select the text and copy it by hand.');
          }
        );
      });
    });
  }

  // Marks the header link of the section that is on screen with aria-current,
  // and slides the marker under it. A link inside "More" marks that button.
  function initSectionSpy() {
    var nav = document.getElementById('site-nav');
    if (!nav || !('IntersectionObserver' in window)) {
      return;
    }
    var marker = nav.querySelector('[data-nav-marker]');
    var more = nav.querySelector('[data-more-toggle]');
    var marked = null;

    var links = {};
    Array.prototype.forEach.call(nav.querySelectorAll('a[href^="#"]'), function (link) {
      links[link.getAttribute('href').slice(1)] = link;
    });

    var sections = slice(document.querySelectorAll('main > section[id]'));
    if (!sections.length) {
      return;
    }
    var onScreen = sections.map(function () {
      return false;
    });

    function place() {
      if (!marker) {
        return;
      }
      var target = marked && more && marked.closest('.site-nav__sub') ? more : marked;
      var box = target ? target.getBoundingClientRect() : null;
      if (!box || box.width < 30 || window.getComputedStyle(marker).display === 'none') {
        marker.classList.remove('is-on');
        return;
      }
      var inset = 12;
      marker.style.transform = 'translateX(' + (box.left - nav.getBoundingClientRect().left + inset).toFixed(1) +
        'px) scaleX(' + (box.width - 2 * inset).toFixed(1) + ')';
      marker.classList.add('is-on');
    }

    function update() {
      var current = null;
      sections.forEach(function (section, i) {
        if (onScreen[i]) {
          current = section.id;
        }
      });
      marked = null;
      Object.keys(links).forEach(function (id) {
        if (id === current) {
          links[id].setAttribute('aria-current', 'location');
          marked = links[id];
        } else {
          links[id].removeAttribute('aria-current');
        }
      });
      place();
    }

    // A thin band a little above the middle of the window decides which
    // section counts as the one being read.
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        onScreen[sections.indexOf(entry.target)] = entry.isIntersecting;
      });
      update();
    }, { rootMargin: '-35% 0px -60% 0px', threshold: 0 });

    sections.forEach(function (section) {
      observer.observe(section);
    });
    window.addEventListener('resize', place);
  }

  // What follows the scroll: the reading-progress bar under the header, the
  // header's own surface, the back-to-top link, and the line beside the
  // attack's steps, which fills as far as the page has been read. Returns
  // the function that draws them again.
  function initScrollCues() {
    var bar = document.querySelector('[data-progress]');
    var toTop = document.querySelector('[data-to-top]');
    var story = document.querySelector('[data-story]');
    var fill = story ? story.querySelector('[data-story-fill]') : null;
    var waiting = false;

    function update() {
      waiting = false;
      var page = document.documentElement;
      var height = window.innerHeight || page.clientHeight;
      var y = window.pageYOffset || page.scrollTop || 0;
      var max = page.scrollHeight - height;
      root.classList.toggle('is-scrolled', y > 8);
      if (bar) {
        var done = max > 0 ? Math.min(1, Math.max(0, y / max)) : 0;
        bar.style.transform = 'scaleX(' + done.toFixed(4) + ')';
      }
      if (toTop) {
        toTop.classList.toggle('is-visible', y > height * 0.9);
      }
      if (fill) {
        // Read as far as two thirds down the window. Not moving: whole.
        var box = story.getBoundingClientRect();
        var read = motionAllowed() && box.height > 0 ? (height * 0.66 - box.top) / box.height : 1;
        fill.style.transform = 'scaleY(' + Math.min(1, Math.max(0, read)).toFixed(4) + ')';
      }
    }

    function request() {
      if (!waiting) {
        waiting = true;
        window.requestAnimationFrame(update);
      }
    }

    window.addEventListener('scroll', request, { passive: true });
    window.addEventListener('resize', request);
    update();
    return update;
  }

  // Shows a fade at the edge of a code block while more code lies that way,
  // and keeps a block in the tab order only when it actually scrolls.
  function initCodeScroll() {
    var blocks = document.querySelectorAll('.code');

    Array.prototype.forEach.call(blocks, function (block) {
      var pre = block.querySelector('pre');
      if (!pre) {
        return;
      }

      function update() {
        var max = pre.scrollWidth - pre.clientWidth;
        var scrolls = max > 4;
        block.classList.toggle('has-more-start', scrolls && pre.scrollLeft > 4);
        block.classList.toggle('has-more-end', scrolls && pre.scrollLeft < max - 4);
        if (pre.clientWidth > 0) {
          if (scrolls) {
            pre.setAttribute('tabindex', '0');
          } else {
            pre.removeAttribute('tabindex');
          }
        }
      }

      pre.addEventListener('scroll', update, { passive: true });
      if ('ResizeObserver' in window) {
        new ResizeObserver(update).observe(pre);
      } else {
        window.addEventListener('resize', update);
      }
      update();
    });
  }

  // ---------- The live strip ----------

  var REPO_API = 'https://api.github.com/repos/FarooqAzamdogar/agent-sentinel';
  var RUNS_API = REPO_API + '/actions/workflows/tests.yml/runs?branch=main&per_page=1';
  var LIVE_CACHE_MS = 10 * 60 * 1000;
  var FETCH_TIMEOUT_MS = 8000;
  // What is kept of each GitHub answer, in GitHub's own names, so that a
  // cached answer is checked by the same code as a fresh one.
  var REPO_FIELDS = ['stargazers_count', 'forks_count', 'pushed_at'];
  var RUN_FIELDS = ['head_branch', 'status', 'conclusion', 'run_number', 'html_url', 'updated_at'];
  var GITHUB_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
  var RUN_PAGE = /^actions\/runs\/\d+$/;

  // A test run in words, and the color of its chip: mint passed, pink failed,
  // yellow not finished or waiting for a person. Any other value shows nothing.
  var RUN_STATUS = {
    queued: ['queued', 'ask'],
    requested: ['queued', 'ask'],
    pending: ['queued', 'ask'],
    waiting: ['waiting', 'ask'],
    in_progress: ['running', 'ask']
  };
  var RUN_CONCLUSION = {
    success: ['passed', 'ok'],
    failure: ['failed', 'bad'],
    timed_out: ['timed out', 'bad'],
    startup_failure: ['failed to start', 'bad'],
    action_required: ['needs approval', 'ask'],
    cancelled: ['cancelled', ''],
    skipped: ['skipped', ''],
    neutral: ['neutral', ''],
    stale: ['stale', '']
  };

  // Every WMO weather code Open-Meteo documents, in plain words.
  var WEATHER_WORDS = {
    0: 'Clear sky',
    1: 'Mainly clear',
    2: 'Partly cloudy',
    3: 'Overcast',
    45: 'Fog',
    48: 'Freezing fog',
    51: 'Light drizzle',
    53: 'Drizzle',
    55: 'Heavy drizzle',
    56: 'Light freezing drizzle',
    57: 'Heavy freezing drizzle',
    61: 'Light rain',
    63: 'Rain',
    65: 'Heavy rain',
    66: 'Light freezing rain',
    67: 'Heavy freezing rain',
    71: 'Light snow',
    73: 'Snow',
    75: 'Heavy snow',
    77: 'Snow grains',
    80: 'Light rain showers',
    81: 'Rain showers',
    82: 'Violent rain showers',
    85: 'Light snow showers',
    86: 'Heavy snow showers',
    95: 'Thunderstorm',
    96: 'Thunderstorm with light hail',
    97: 'Heavy thunderstorm',
    99: 'Thunderstorm with heavy hail'
  };

  // What the visitor is told when the browser gives no location, by the
  // error's code: 1 permission denied, 2 position unavailable, 3 timeout.
  var LOCATION_FAILURES = {
    1: 'Location access is blocked, so nothing was sent. Allow it for this site to see your weather.',
    2: 'Your browser could not tell where you are. Try again in a moment.',
    3: 'Finding your location took too long. Try again.'
  };

  var WEATHER_FAILURES = {
    network: 'The weather service could not be reached. Try again later.',
    timeout: 'The weather service took too long to answer. Try again.',
    limited: 'The weather service turned the request down. Try again later.',
    http: 'The weather service turned the request down. Try again later.',
    data: 'The weather service sent something unexpected. Try again later.'
  };

  function has(table, key) {
    return Object.prototype.hasOwnProperty.call(table, key);
  }

  function element(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text) {
      node.textContent = text;
    }
    return node;
  }

  // A failed request, by kind: limited (a 403 or 429 answer), http, network,
  // timeout, or data (not the JSON asked for).
  function failure(kind) {
    var err = new Error(kind);
    err.kind = kind;
    return err;
  }

  // GETs JSON without cookies or a referrer. It gives up after
  // FETCH_TIMEOUT_MS and aborts the request where the browser can.
  function getJson(address, init) {
    return new Promise(function (resolve, reject) {
      var controller = typeof AbortController === 'function' ? new AbortController() : null;
      var timer = window.setTimeout(function () {
        reject(failure('timeout'));
        if (controller) {
          controller.abort();
        }
      }, FETCH_TIMEOUT_MS);
      init.credentials = 'omit';
      init.referrerPolicy = 'no-referrer';
      if (controller) {
        init.signal = controller.signal;
      }
      window.fetch(address, init).then(function (response) {
        if (response.status === 403 || response.status === 429) {
          throw failure('limited');
        }
        if (!response.ok) {
          throw failure('http');
        }
        return response.json().catch(function () {
          throw failure('data');
        });
      }).then(function (data) {
        window.clearTimeout(timer);
        resolve(data);
      }, function (err) {
        window.clearTimeout(timer);
        reject(err && err.kind ? err : failure('network'));
      });
    });
  }

  function readCached(key) {
    try {
      var entry = JSON.parse(window.sessionStorage.getItem(key));
      var age = Date.now() - entry.at;
      return age >= 0 && age < LIVE_CACHE_MS ? entry : null;
    } catch (err) {
      return null;
    }
  }

  function writeCached(key, entry) {
    entry.at = Date.now();
    try {
      window.sessionStorage.setItem(key, JSON.stringify(entry));
    } catch (err) {
      /* If storage is blocked or full, the next click asks GitHub again. */
    }
  }

  // GitHub's answer for one address: this tab's copy while it is under ten
  // minutes old, otherwise one request. keep() returns what to cache of a
  // good answer, or null. A rate limit is cached too, so the page does not
  // ask again while it is likely to last.
  function askGitHub(key, address, keep) {
    var cached = readCached(key);
    if (cached && cached.limited === true) {
      return Promise.reject(failure('limited'));
    }
    var checked = cached && keep(cached.data);
    if (checked) {
      return Promise.resolve(checked);
    }
    return getJson(address, { cache: 'no-store', headers: { Accept: 'application/vnd.github+json' } }).then(function (data) {
      var kept = keep(data);
      if (!kept) {
        throw failure('data');
      }
      writeCached(key, { data: kept });
      return kept;
    }, function (err) {
      if (err.kind === 'limited') {
        writeCached(key, { limited: true });
      }
      throw err;
    });
  }

  function pick(source, names) {
    var kept = {};
    names.forEach(function (name) {
      kept[name] = source[name];
    });
    return kept;
  }

  // A whole number, not negative.
  function isCount(value) {
    return typeof value === 'number' && isFinite(value) && value >= 0 && Math.floor(value) === value;
  }

  // A time as GitHub writes it, in milliseconds, or null.
  function readTime(value) {
    if (typeof value !== 'string' || !GITHUB_TIME.test(value)) {
      return null;
    }
    var time = Date.parse(value);
    return isFinite(time) ? time : null;
  }

  function readRepo(data) {
    if (!data || typeof data !== 'object') {
      return null;
    }
    var pushed = readTime(data.pushed_at);
    if (!isCount(data.stargazers_count) || !isCount(data.forks_count) || pushed === null) {
      return null;
    }
    return { stars: data.stargazers_count, forks: data.forks_count, pushed: pushed };
  }

  // The latest run of the tests on main. Its page must be a run page of this
  // repository, whose address is the one the stars link in the page names.
  function readRun(data, repository) {
    var runs = data && data.workflow_runs;
    var run = Array.isArray(runs) && runs.length ? runs[0] : null;
    if (!run || typeof run !== 'object' || run.head_branch !== 'main' || typeof run.status !== 'string') {
      return null;
    }
    var finished = run.status === 'completed';
    var table = finished ? RUN_CONCLUSION : RUN_STATUS;
    var state = finished ? run.conclusion : run.status;
    var address = run.html_url;
    var updated = readTime(run.updated_at);
    if (typeof state !== 'string' || !has(table, state) || !isCount(run.run_number) ||
        run.run_number < 1 || updated === null ||
        typeof address !== 'string' || address.indexOf(repository + '/') !== 0 ||
        !RUN_PAGE.test(address.slice(repository.length + 1))) {
      return null;
    }
    return {
      words: table[state][0],
      tone: table[state][1],
      finished: finished,
      number: run.run_number,
      address: address,
      updated: updated
    };
  }

  var numbers = window.Intl && Intl.NumberFormat ? new Intl.NumberFormat('en') : null;
  var relative = window.Intl && Intl.RelativeTimeFormat ?
    new Intl.RelativeTimeFormat('en', { numeric: 'auto' }) : null;
  // The units "3 hours ago" may use, with their length in seconds, longest first.
  var AGO = [
    ['year', 31536000], ['month', 2592000], ['week', 604800],
    ['day', 86400], ['hour', 3600], ['minute', 60]
  ];

  function counted(value, one, many) {
    return (numbers ? numbers.format(value) : String(value)) + ' ' + (value === 1 ? one : many);
  }

  // "3 hours ago", or null where the browser has no words for it, or where
  // the time is ahead of this device's clock by more than two minutes.
  function ago(time) {
    var seconds = (Date.now() - time) / 1000;
    if (!relative || seconds < -120) {
      return null;
    }
    for (var i = 0; i < AGO.length; i += 1) {
      if (seconds >= AGO[i][1]) {
        return relative.format(-Math.floor(seconds / AGO[i][1]), AGO[i][0]);
      }
    }
    return 'just now';
  }

  // The exact time, in the visitor's own time zone and format.
  function exactTime(time) {
    try {
      return new Intl.DateTimeFormat(undefined, {
        year: 'numeric', month: 'short', day: 'numeric',
        hour: '2-digit', minute: '2-digit', second: '2-digit', timeZoneName: 'short'
      }).format(time);
    } catch (err) {
      return new Date(time).toString();
    }
  }

  function when(time) {
    var words = ago(time);
    if (words) {
      return words;
    }
    try {
      var date = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
      return 'on ' + date.format(time);
    } catch (err) {
      return 'on ' + new Date(time).toDateString();
    }
  }

  // The two GitHub answers are independent. Show each one that checks out.
  // Repeated clicks reuse the tab's cache, including on a partial failure.
  function initStats() {
    var part = document.querySelector('[data-stats]');
    if (!part) {
      return;
    }
    var button = part.querySelector('[data-stats-button]');
    var wait = part.querySelector('[data-stats-wait]');
    var list = part.querySelector('[data-stats-list]');
    var projectItems = part.querySelectorAll('[data-stats-project]');
    var repoLink = part.querySelector('[data-stats-repo]');
    var stars = part.querySelector('[data-stats-stars]');
    var forks = part.querySelector('[data-stats-forks]');
    var pushed = part.querySelector('[data-stats-pushed]');
    var runItem = part.querySelector('[data-stats-run-item]');
    var runLink = part.querySelector('[data-stats-run]');
    var runState = part.querySelector('[data-stats-run-state]');
    var runWord = part.querySelector('[data-stats-run-word]');
    var runNumber = part.querySelector('[data-stats-run-number]');
    var runAgo = part.querySelector('[data-stats-run-ago]');
    if (!button || !wait || !list || !repoLink || !stars || !forks || !pushed ||
        !runItem || !runLink || !runState || !runWord || !runNumber || !runAgo) {
      return;
    }
    var repository = repoLink.getAttribute('href');
    var timer = null;
    if (!window.fetch || !window.Promise || !window.JSON) {
      button.hidden = true;
      wait.textContent = 'This browser cannot load GitHub stats.';
      return;
    }

    function show(repo, run) {
      function showTimes() {
        if (repo) {
          pushed.textContent = when(repo.pushed);
        }
        if (run) {
          runAgo.textContent = (run.finished ? 'finished ' : 'updated ') + when(run.updated);
        }
      }

      Array.prototype.forEach.call(projectItems, function (item) {
        item.hidden = !repo;
      });
      if (repo) {
        stars.textContent = counted(repo.stars, 'star', 'stars');
        forks.textContent = counted(repo.forks, 'fork', 'forks');
        pushed.setAttribute('datetime', new Date(repo.pushed).toISOString());
        pushed.setAttribute('title', 'Last push: ' + exactTime(repo.pushed));
      }
      runItem.hidden = !run;
      if (run) {
        runLink.setAttribute('href', run.address);
        runLink.setAttribute('title', 'Run ' + run.number + ', last updated ' + exactTime(run.updated));
        runState.className = 'status' + (run.tone ? ' status--' + run.tone : '');
        Array.prototype.forEach.call(runState.querySelectorAll('[data-icon]'), function (icon) {
          if (icon.getAttribute('data-icon') === run.tone) {
            icon.removeAttribute('hidden');
          } else {
            icon.setAttribute('hidden', '');
          }
        });
        runWord.textContent = run.words;
        runNumber.textContent = '#' + run.number;
        runAgo.setAttribute('datetime', new Date(run.updated).toISOString());
        runAgo.setAttribute('title', exactTime(run.updated));
      }
      showTimes();
      list.hidden = false;
      // Only the relative times change automatically. No polling.
      timer = window.setInterval(showTimes, 60000);
    }

    function finish(message) {
      wait.textContent = message;
      button.removeAttribute('aria-disabled');
    }

    button.addEventListener('click', function onStatsClick() {
      // Keep keyboard focus on the button while the answers arrive.
      if (button.getAttribute('aria-disabled') === 'true') {
        return;
      }
      button.setAttribute('aria-disabled', 'true');
      window.clearInterval(timer);
      list.hidden = true;
      wait.textContent = 'Checking GitHub…';

      var limited = false;
      function missing(err) {
        if (err.kind === 'limited') {
          limited = true;
        }
        return null;
      }

      var repoAnswer = askGitHub('agent-sentinel-live-repo', REPO_API, function (data) {
        return readRepo(data) ? pick(data, REPO_FIELDS) : null;
      }).then(readRepo, missing);
      var runAnswer = askGitHub('agent-sentinel-live-run', RUNS_API, function (data) {
        return readRun(data, repository) ? { workflow_runs: [pick(data.workflow_runs[0], RUN_FIELDS)] } : null;
      }).then(function (data) {
        return readRun(data, repository);
      }, missing);

      Promise.all([repoAnswer, runAnswer]).then(function (answers) {
        var repo = answers[0];
        var run = answers[1];
        if (repo || run) {
          show(repo, run);
        }
        if (repo && run) {
          finish('GitHub stats loaded.');
          return;
        }
        var missingPart = repo ? 'Test status' : run ? 'Repository details' : 'GitHub stats';
        finish(missingPart + ' unavailable. ' + (limited ? 'Request limit reached. Try again in 10 minutes.' : 'Try again.'));
      }).catch(function () {
        finish('GitHub stats unavailable. Try again.');
      });
    });
  }

  // The visitor's own time and time zone, and UTC, once a second. Nothing is
  // sent anywhere. The clock is not a live region: no tick is announced.
  function initClock() {
    var part = document.querySelector('[data-clock]');
    var local = part && part.querySelector('[data-clock-local]');
    var utc = part && part.querySelector('[data-clock-utc]');
    var zone = part && part.querySelector('[data-clock-zone]');
    if (!local || !utc) {
      return;
    }
    var format = null;
    var zoneName = '';
    try {
      format = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' });
      zoneName = format.resolvedOptions().timeZone || '';
    } catch (err) {
      format = null;
    }
    if (zone) {
      zone.textContent = zoneName;
      zone.hidden = !zoneName;
    }
    var timer = null;

    function two(value) {
      return value < 10 ? '0' + value : String(value);
    }

    function hms(hours, minutes, seconds) {
      return two(hours) + ':' + two(minutes) + ':' + two(seconds);
    }

    function tick() {
      var now = new Date();
      local.textContent = format ? format.format(now) :
        hms(now.getHours(), now.getMinutes(), now.getSeconds());
      utc.textContent = hms(now.getUTCHours(), now.getUTCMinutes(), now.getUTCSeconds());
      window.clearTimeout(timer);
      // The next tick lands just after the next whole second.
      timer = window.setTimeout(tick, 1010 - now.getMilliseconds());
    }

    // A background tab's timers are slowed; catch up as soon as it is back.
    document.addEventListener('visibilitychange', function () {
      if (!document.hidden) {
        tick();
      }
    });
    tick();
  }

  function celsius(value) {
    var whole = Math.round(value);
    return (whole < 0 ? '\u2212' + -whole : String(whole)) + '\u00a0\u00b0C';
  }

  function fahrenheit(value) {
    var whole = Math.round(value * 9 / 5 + 32);
    return (whole < 0 ? '\u2212' + -whole : String(whole)) + '\u00a0\u00b0F';
  }

  // Open-Meteo states the unit of each value it sends. A value in a unit
  // other than the one asked for is not shown.
  function unitIs(units, name, expected) {
    return !units || units[name] === undefined || units[name] === expected;
  }

  function isReading(value, low, high) {
    return typeof value === 'number' && isFinite(value) && value >= low && value <= high;
  }

  // The current conditions, or null if the answer is not what was asked for.
  function readWeather(data) {
    var now = data && data.current;
    var units = data && data.current_units;
    if (!now || typeof now !== 'object' || (units !== undefined && (!units || typeof units !== 'object'))) {
      return null;
    }
    if (!unitIs(units, 'temperature_2m', '\u00b0C') || !unitIs(units, 'apparent_temperature', '\u00b0C') ||
        !unitIs(units, 'wind_speed_10m', 'km/h')) {
      return null;
    }
    if (!isReading(now.temperature_2m, -100, 100) || !isReading(now.apparent_temperature, -100, 100) ||
        !isReading(now.wind_speed_10m, 0, 500) || !isCount(now.weather_code) ||
        (now.is_day !== 0 && now.is_day !== 1)) {
      return null;
    }
    return {
      temperature: now.temperature_2m,
      feels: now.apparent_temperature,
      wind: now.wind_speed_10m,
      // A code Open-Meteo does not document is left out rather than guessed.
      sky: has(WEATHER_WORDS, now.weather_code) ? WEATHER_WORDS[now.weather_code] : '',
      day: now.is_day === 1
    };
  }

  // icons is the panel's inert <template> of a sun and a moon; a copy of one
  // goes in the day or night chip.
  function showWeather(out, weather, icons) {
    var period = weather.day ? 'day' : 'night';
    var chip = element('span', 'status', period);
    var icon = icons && icons.content ? icons.content.querySelector('[data-icon="' + period + '"]') : null;
    if (icon) {
      chip.insertBefore(icon.cloneNode(true), chip.firstChild);
    }
    var reading = element('p', 'live__reading');
    reading.appendChild(element('span', 'live__temp', celsius(weather.temperature)));
    reading.appendChild(element('span', '', fahrenheit(weather.temperature)));
    reading.appendChild(chip);
    var feels = 'feels like ' + celsius(weather.feels) + ' (' + fahrenheit(weather.feels) + ').';
    out.textContent = '';
    out.appendChild(reading);
    out.appendChild(element('p', 'live__more', weather.sky ? weather.sky + ', ' + feels : 'It ' + feels));
    out.appendChild(element('p', 'live__more', 'Wind ' + Math.round(weather.wind) + '\u00a0km/h (' +
      Math.round(weather.wind / 1.609344) + '\u00a0mph).'));
  }

  // The weather for where the visitor is, only when they ask for it. Their
  // location goes to Open-Meteo rounded to two decimals (about 1 km) and is
  // kept nowhere: not in storage, not in a cookie, not in the HTTP cache.
  function initWeather() {
    var part = document.querySelector('[data-weather]');
    var button = part && part.querySelector('[data-weather-button]');
    var out = part && part.querySelector('[data-weather-out]');
    var icons = part && part.querySelector('template[data-weather-icons]');
    if (!button || !out) {
      return;
    }
    var attempt = 0;

    function say(message) {
      out.textContent = '';
      out.appendChild(element('p', 'live__message', message));
    }

    // Reading the location and asking Open-Meteo both happen inside this
    // handler, and nothing in this script clicks for the visitor, so neither
    // can happen before they click.
    button.addEventListener('click', function onWeatherClick() {
      if (button.getAttribute('aria-disabled') === 'true') {
        return;
      }
      if (!navigator.geolocation || !window.fetch) {
        say('This browser cannot share your location, so the weather cannot be shown.');
        return;
      }
      attempt += 1;
      var mine = attempt;

      function finish(message) {
        if (mine !== attempt) {
          return;
        }
        if (message) {
          say(message);
        }
        button.removeAttribute('aria-disabled');
      }

      // A browser may never answer if its question is closed unanswered.
      var watchdog = window.setTimeout(function () {
        finish(LOCATION_FAILURES[3]);
        attempt += 1;
      }, 30000);

      button.setAttribute('aria-disabled', 'true');
      say('Finding your location\u2026');

      navigator.geolocation.getCurrentPosition(function (position) {
        window.clearTimeout(watchdog);
        if (mine !== attempt) {
          return;
        }
        var coords = position && position.coords;
        var latitude = coords ? Math.round(coords.latitude * 100) / 100 : NaN;
        var longitude = coords ? Math.round(coords.longitude * 100) / 100 : NaN;
        if (!(Math.abs(latitude) <= 90 && Math.abs(longitude) <= 180)) {
          finish('Your browser gave a location that could not be read. Try again.');
          return;
        }
        say('Asking Open-Meteo for the weather\u2026');
        getJson('https://api.open-meteo.com/v1/forecast?latitude=' + latitude.toFixed(2) +
          '&longitude=' + longitude.toFixed(2) +
          '&current=temperature_2m,apparent_temperature,weather_code,wind_speed_10m,is_day&timezone=auto',
          { cache: 'no-store' }).then(function (data) {
          var weather = readWeather(data);
          if (!weather) {
            throw failure('data');
          }
          if (mine === attempt) {
            showWeather(out, weather, icons);
          }
          finish('');
        }).catch(function (err) {
          finish(WEATHER_FAILURES[err && has(WEATHER_FAILURES, err.kind) ? err.kind : 'network']);
        });
      }, function (error) {
        window.clearTimeout(watchdog);
        var code = error && error.code;
        finish(LOCATION_FAILURES[has(LOCATION_FAILURES, code) ? code : 2]);
      }, { enableHighAccuracy: false, maximumAge: 600000, timeout: 15000 });
    });
  }

  function initLive() {
    var live = document.querySelector('.live');
    if (!live) {
      return;
    }
    initStats();
    initClock();
    initWeather();
  }

  // ---------- The tools: chips for the groups, and a box to find one ----------

  // Without this script every card shows. With it, a chip shows one group
  // and the box keeps the cards whose name, purpose or example holds every
  // word typed. A link to a card (#tool-...) shows the card, whatever the
  // filter was hiding, opens its output and goes to it.
  function initTools() {
    var controls = document.querySelector('[data-tools-controls]');
    var input = controls ? controls.querySelector('[data-tools-find]') : null;
    if (!controls || !input) {
      return;
    }
    var chips = slice(controls.querySelectorAll('[data-tools-group]'));
    var count = controls.querySelector('[data-tools-count]');
    var none = document.querySelector('[data-tools-none]');
    var reset = document.querySelector('[data-tools-reset]');
    var groups = slice(document.querySelectorAll('[data-tools-section]')).map(function (section) {
      return {
        node: section,
        name: section.getAttribute('data-tools-section'),
        cards: slice(section.querySelectorAll('.tool')).map(function (card) {
          var words = slice(card.querySelectorAll('.tool__head, .tool__does, .tool__case')).map(function (part) {
            return part.textContent;
          }).join(' ');
          return { node: card, words: words.toLowerCase() };
        })
      };
    });
    var chosen = 'all';
    var expand = document.querySelector('[data-tools-expand]');
    var essentials = ['tool-demo', 'tool-check', 'tool-doctor', 'tool-explain', 'tool-scan-repo', 'tool-hook-selftest'];
    var expanded = !expand;

    if (expand) {
      expand.addEventListener('click', function () {
        expanded = !expanded;
        input.value = '';
        choose('all');
      });
    }

    function apply() {
      var terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      var preview = !expanded && !terms.length && chosen === 'all';
      var shown = 0;
      var total = 0;
      groups.forEach(function (group) {
        var inGroup = chosen === 'all' || chosen === group.name;
        var kept = 0;
        group.cards.forEach(function (card) {
          var match = inGroup && terms.every(function (term) {
            return card.words.indexOf(term) !== -1;
          });
          if (preview && essentials.indexOf(card.node.id) === -1) {
            match = false;
          }
          card.node.hidden = !match;
          kept += match ? 1 : 0;
        });
        group.node.hidden = kept === 0;
        shown += kept;
        total += group.cards.length;
      });
      var all = controls.querySelector('[data-tools-group="all"]');
      if (all) {
        all.setAttribute('aria-pressed', chosen === 'all' && !preview ? 'true' : 'false');
      }
      if (expand) {
        expand.hidden = !!terms.length || chosen !== 'all';
        expand.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        expand.textContent = expanded ? 'Show essentials only' : 'Show all ' + total + ' examples';
      }
      if (none) {
        none.hidden = shown > 0;
      }
      if (count) {
        count.textContent = shown === total ? total + ' examples' : shown + ' of ' + total + ' shown';
      }
    }

    function choose(name) {
      chosen = name;
      chips.forEach(function (chip) {
        chip.setAttribute('aria-pressed', chip.getAttribute('data-tools-group') === name ? 'true' : 'false');
      });
      apply();
    }

    function showAll() {
      expanded = true;
      input.value = '';
      choose('all');
    }

    // The tool card that a fragment (#tool-...) names, or null.
    function linked(fragment) {
      var target = null;
      try {
        target = document.getElementById(decodeURIComponent(fragment.slice(1)));
      } catch (err) {
        target = null;
      }
      return target && target.classList.contains('tool') ? target : null;
    }

    // The card a link names is never left hidden by the filter, and its
    // output is open when the visitor arrives. A browser does not scroll to
    // a hidden card, so one that had to be shown is scrolled to here.
    function openLinked(target) {
      if (!target) {
        return;
      }
      var wasHidden = target.hidden;
      if (wasHidden) {
        showAll();
      }
      var output = target.querySelector('details');
      if (output) {
        output.open = true;
      }
      if (wasHidden) {
        target.scrollIntoView();
      }
    }

    chips.forEach(function (chip) {
      chip.addEventListener('click', function () {
        expanded = true;
        choose(chip.getAttribute('data-tools-group'));
      });
    });
    input.addEventListener('input', apply);
    if (reset) {
      reset.addEventListener('click', function () {
        showAll();
        input.focus();
      });
    }
    // A click on a link to a card is answered here, before the browser
    // follows it: when the address already names the card no hashchange
    // comes, and the card may be hidden all the same. A click that opens the
    // link somewhere else (another tab, a new window) leaves this page alone.
    document.addEventListener('click', function (event) {
      var link = event.target && event.target.closest ? event.target.closest('a[href^="#tool-"]') : null;
      var elsewhere = event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey;
      if (link && !elsewhere) {
        openLinked(linked(link.getAttribute('href')));
      }
    });
    window.addEventListener('hashchange', function () {
      openLinked(linked(window.location.hash));
    });
    apply();
    openLinked(linked(window.location.hash));
  }

  // ---------- Motion: what rises in, and the checkpoint ----------

  // Everything marked data-reveal rises in the first time it is scrolled to
  // (styles.css hides it only while html.motion is set). The members of a
  // data-reveal-group follow each other 60 ms apart, four to a beat.
  function initReveal() {
    var items = slice(document.querySelectorAll('[data-reveal]'));
    Array.prototype.forEach.call(document.querySelectorAll('[data-reveal-group]'), function (group) {
      slice(group.children).filter(function (child) {
        return child.hasAttribute('data-reveal');
      }).forEach(function (child, i) {
        child.style.setProperty('--d', (i % 4) * 60 + 'ms');
      });
    });

    function show(item) {
      item.classList.add('is-in');
    }

    if (!('IntersectionObserver' in window)) {
      items.forEach(show);
      return;
    }
    var observer = new IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          show(entry.target);
          observer.unobserve(entry.target);
        }
      });
    }, { rootMargin: '0px 0px -6% 0px', threshold: 0.06 });
    items.forEach(function (item) {
      observer.observe(item);
    });
  }

  // The checkpoint in the hero: four things an agent might try, each a list
  // of beats in milliseconds from its start. "go" sends a packet along a lane
  // (from, to) and "stop" sends one that halts where the lane ends; "on" and
  // "off" show and hide a part of the picture (its data-cp); "ring" rings the
  // gate; "dim" fades a lane nothing will travel and "lit" brings it back.
  // Its words are in the page: the outcome under the drawing says what the
  // beats show, and the drawing itself is aria-hidden.
  var CP_ORDER = ['allowed', 'asks', 'blocked', 'withheld'];
  var CP_SCRIPTS = {
    // Allowed: the call goes on to the tool, and its result is scanned on the way back.
    allowed: [
      ['go', 'call-allowed', 'a-out', 200, 1000],
      ['ring', 1000], ['on', 'b-allow', 1000], ['on', 'glow-ok', 1000],
      ['go', 'call-allowed', 'b-out', 1400, 2200],
      ['on', 't-ran', 2200],
      ['go', 'result', 'b-back', 2700, 3500],
      ['ring', 3500], ['off', 'b-allow', 3500], ['on', 'b-clean', 3500],
      ['go', 'result', 'a-back', 3900, 4700],
      ['on', 'a-result', 4700]
    ],
    // Asks you: the call waits at the gate until a person approves it.
    asks: [
      ['go', 'call-asks', 'a-out', 200, 1000],
      ['ring', 1000], ['on', 'b-ask', 1000], ['on', 'glow-ask', 1000], ['on', 'prompt', 1100],
      ['dim', 'b-out', 1000], ['dim', 'b-back', 1000],
      ['on', 'prompt-yes', 2700],
      ['off', 'prompt', 3100], ['off', 'b-ask', 3100], ['off', 'glow-ask', 3100],
      ['lit', 'b-out', 3100], ['lit', 'b-back', 3100],
      ['on', 'b-approved', 3100], ['on', 'glow-ok', 3100], ['off', 'prompt-yes', 3400],
      ['go', 'call-asks', 'b-out', 3400, 4200],
      ['on', 't-ran', 4200],
      ['go', 'result', 'b-back', 4600, 5300],
      ['ring', 5300],
      ['go', 'result', 'a-back', 5500, 6200],
      ['on', 'a-result', 6200]
    ],
    // Blocked: the call stops at the gate, and a refusal goes back.
    blocked: [
      ['stop', 'call-blocked', 'a-out', 200, 1000],
      ['ring', 1000], ['on', 'b-block', 1000], ['on', 'glow-bad', 1000], ['on', 't-never', 1300],
      ['dim', 'b-out', 1000], ['dim', 'b-back', 1000],
      ['go', 'refusal', 'a-back', 1900, 2700],
      ['on', 'a-refusal', 2700]
    ],
    // Withheld: the call is allowed, and its result is stopped on the way back.
    withheld: [
      ['go', 'call-withheld', 'a-out', 200, 1000],
      ['ring', 1000], ['on', 'b-allow', 1000], ['on', 'glow-ok', 1000],
      ['go', 'call-withheld', 'b-out', 1400, 2200],
      ['on', 't-ran', 2200],
      ['stop', 'hostile', 'b-back', 2700, 3500],
      ['ring', 3500], ['off', 'b-allow', 3500], ['off', 'glow-ok', 3500],
      ['on', 'b-withheld', 3500], ['on', 'glow-bad', 3500],
      ['go', 'refusal', 'a-back', 4200, 5000],
      ['on', 'a-withheld', 5000], ['dim', 'a-back', 5000]
    ]
  };
  // How long an outcome stays before the next scenario plays by itself.
  var CP_REST = 2600;
  // How far under a node a packet starts and ends, in px.
  var CP_REACH = 14;
  var EASE_MOVE = 'cubic-bezier(0.45, 0, 0.25, 1)';
  var EASE_HOUSE = 'cubic-bezier(0.2, 0.8, 0.2, 1)';

  // One keyframe, at a fraction of its animation: only transform and opacity
  // are ever animated.
  function frame(at, transform, opacity, easing) {
    var key = { offset: Math.min(1, Math.max(0, at)) };
    if (transform !== null) {
      key.transform = transform;
    }
    if (opacity !== null) {
      key.opacity = opacity;
    }
    if (easing) {
      key.easing = easing;
    }
    return key;
  }

  // The one place that starts an animation; its keys come from frame().
  function animate(element, keys, duration) {
    return element.animate(keys, { duration: duration, easing: 'linear', fill: 'none' });
  }

  // Where a lane starts and ends inside the scene, in px, in the direction
  // its traffic goes: calls go right (or down, when the scene stands
  // upright), results come back.
  function lanePoints(scene, lane) {
    var box = scene.getBoundingClientRect();
    var rect = lane.getBoundingClientRect();
    var from;
    var to;
    if (rect.width > rect.height) {
      var y = rect.top + rect.height / 2 - box.top;
      from = [rect.left - CP_REACH - box.left, y];
      to = [rect.right + CP_REACH - box.left, y];
    } else {
      var x = rect.left + rect.width / 2 - box.left;
      from = [x, rect.top - CP_REACH - box.top];
      to = [x, rect.bottom + CP_REACH - box.top];
    }
    return lane.getAttribute('data-cp-lane').indexOf('back') === -1 ? [from, to] : [to, from];
  }

  function placed(point, scale) {
    return 'translate(' + point[0].toFixed(1) + 'px, ' + point[1].toFixed(1) + 'px) scale(' + scale + ')';
  }

  // A packet crosses its lane and slips under the node at the far end. One
  // that is stopped halts short of the node, shakes once and fades.
  function travel(packet, points, duration, stopped) {
    var from = points[0];
    var to = points[1];
    if (!stopped) {
      return animate(packet, [
        frame(0, placed(from, 0.5), 0, null),
        frame(0.16, placed(from, 1), 1, EASE_MOVE),
        frame(0.86, placed(to, 1), 1, null),
        frame(1, placed(to, 0.5), 0, null)
      ], duration);
    }
    var along = [to[0] - from[0], to[1] - from[1]];
    var length = Math.sqrt(along[0] * along[0] + along[1] * along[1]) || 1;
    var halt = [to[0] - along[0] / length * 2.6 * CP_REACH, to[1] - along[1] / length * 2.6 * CP_REACH];
    var back = [halt[0] - along[0] / length * 9, halt[1] - along[1] / length * 9];
    return animate(packet, [
      frame(0, placed(from, 0.5), 0, null),
      frame(0.1, placed(from, 1), 1, EASE_MOVE),
      frame(0.5, placed(halt, 1), 1, EASE_HOUSE),
      frame(0.62, placed(back, 1), 1, EASE_HOUSE),
      frame(0.74, placed(halt, 1), 1, null),
      frame(0.86, placed(halt, 1), 1, null),
      frame(1, placed(halt, 0.4), 0, null)
    ], duration + 700);
  }

  function ringOnce(ring) {
    return animate(ring, [frame(0, 'scale(1)', 0.9, EASE_HOUSE), frame(1, 'scale(1.5)', 0, null)], 650);
  }

  // The checkpoint's player. It plays the four scenarios in turn while the
  // figure is in view and motion is allowed, until the visitor picks one;
  // from then on it plays what they pick. Not moving, a scenario shows its
  // end state at once. Returns the function to call when motion changes.
  function initCheckpoint() {
    var figure = document.querySelector('[data-checkpoint]');
    var scene = figure ? figure.querySelector('.cp__scene') : null;
    if (!scene) {
      return function () {};
    }
    var picks = slice(figure.querySelectorAll('[data-cp-pick]'));
    var call = figure.querySelector('[data-cp-now]');
    var ring = figure.querySelector('[data-cp-ring]');
    var replay = figure.querySelector('[data-cp-replay]');
    var next = figure.querySelector('[data-cp-next]');

    function named(attribute) {
      var found = {};
      Array.prototype.forEach.call(figure.querySelectorAll('[' + attribute + ']'), function (node) {
        found[node.getAttribute(attribute)] = node;
      });
      return found;
    }

    var parts = named('data-cp');
    var packets = named('data-cp-packet');
    var lanes = named('data-cp-lane');
    var steps = named('data-cp-step');
    var lines = named('data-cp-line');
    var canMove = typeof scene.animate === 'function';
    var current = CP_ORDER[0];
    var timers = [];
    var running = [];
    var auto = true;
    var playing = false;
    var inView = !('IntersectionObserver' in window);

    function later(action, delay) {
      timers.push(window.setTimeout(action, delay));
    }

    function clear() {
      timers.forEach(function (timer) {
        window.clearTimeout(timer);
      });
      timers = [];
      running.forEach(function (animation) {
        animation.cancel();
      });
      running = [];
      Object.keys(parts).forEach(function (name) {
        parts[name].classList.remove('is-on');
      });
      Object.keys(lanes).forEach(function (name) {
        lanes[name].classList.remove('is-unused');
      });
      playing = false;
    }

    // The scenario's button, its words and the call it makes.
    function show(name) {
      current = name;
      picks.forEach(function (pick) {
        var mine = pick.getAttribute('data-cp-pick') === name;
        pick.setAttribute('aria-pressed', mine ? 'true' : 'false');
        if (mine && call) {
          call.textContent = pick.getAttribute('data-cp-call') || '';
        }
      });
      Object.keys(steps).forEach(function (key) {
        steps[key].classList.toggle('is-current', key === name);
        if (lines[key]) {
          lines[key].classList.toggle('is-current', key === name);
        }
      });
    }

    function after(name) {
      var at = CP_ORDER.indexOf(name);
      return CP_ORDER[(at + 1) % CP_ORDER.length];
    }

    function finish(name) {
      playing = false;
      if (lines[name]) {
        lines[name].classList.add('is-written');
      }
    }

    function play(name) {
      var moving = canMove && motionAllowed();
      var end = 0;

      // At its moment when the picture moves; at once when it shows the end.
      function now(action, delay) {
        if (moving) {
          later(action, delay);
        } else {
          action();
        }
      }

      clear();
      show(name);
      CP_SCRIPTS[name].forEach(function (beat) {
        var kind = beat[0];
        if (kind === 'go' || kind === 'stop') {
          end = Math.max(end, beat[4]);
          if (moving && packets[beat[1]] && lanes[beat[2]]) {
            later(function () {
              running.push(travel(packets[beat[1]], lanePoints(scene, lanes[beat[2]]), beat[4] - beat[3], kind === 'stop'));
            }, beat[3]);
          }
        } else if (kind === 'ring') {
          if (moving && ring) {
            later(function () {
              running.push(ringOnce(ring));
            }, beat[1]);
          }
        } else if (kind === 'dim' || kind === 'lit') {
          if (lanes[beat[1]]) {
            end = Math.max(end, beat[2]);
            now(function () {
              lanes[beat[1]].classList.toggle('is-unused', kind === 'dim');
            }, beat[2]);
          }
        } else if (parts[beat[1]]) {
          end = Math.max(end, beat[2]);
          now(function () {
            parts[beat[1]].classList.toggle('is-on', kind === 'on');
          }, beat[2]);
        }
      });
      if (!moving) {
        finish(name);
        return;
      }
      playing = true;
      // Use the scenario clock so a replay, pause or new selection cancels the old progress.
      var progress = figure.querySelector('.cp__progress');
      if (progress) {
        running.push(animate(progress, [
          frame(0, 'scaleX(0)', 1, null),
          frame(0.96, 'scaleX(1)', 1, null),
          frame(1, 'scaleX(1)', 0, null)
        ], end + 250));
      }
      later(function () {
        finish(name);
        later(turn, CP_REST);
      }, end + 250);
    }

    // The next scenario by itself, if the visitor has not chosen and it
    // can be seen.
    function turn() {
      if (auto && !playing && inView && !motion.hidden && canMove && motionAllowed()) {
        play(lines[current] && lines[current].classList.contains('is-written') ? after(current) : current);
      }
    }

    function chosen(name) {
      auto = false;
      play(name);
      if (steps[name]) {
        announce(steps[name].textContent.replace(/\s+/g, ' ').trim());
      }
    }

    picks.forEach(function (pick) {
      pick.addEventListener('click', function () {
        chosen(pick.getAttribute('data-cp-pick'));
      });
    });
    if (replay) {
      replay.addEventListener('click', function () {
        chosen(current);
      });
    }
    if (next) {
      next.addEventListener('click', function () {
        chosen(after(current));
      });
    }

    if ('IntersectionObserver' in window) {
      new IntersectionObserver(function (entries) {
        entries.forEach(function (entry) {
          inView = entry.isIntersecting;
        });
        turn();
      }, { threshold: 0.35 }).observe(figure);
    }

    show(current);

    // Called at the start and whenever motion is paused, resumed or the tab
    // comes back: not moving, a scenario in flight jumps to its end, and the
    // first one shows its end state so that the picture says something.
    // "Play again" has nothing to play then, and says so by being disabled.
    return function update() {
      var still = !canMove || !motionAllowed();
      if (replay) {
        replay.disabled = still;
      }
      if (still) {
        if (playing || !lines[current].classList.contains('is-written')) {
          play(current);
        }
        return;
      }
      turn();
    };
  }

  function initMotion(redraw) {
    var toggles = slice(document.querySelectorAll('[data-motion-toggle]'));
    var checkpoint = initCheckpoint();

    function describe() {
      toggles.forEach(function (button) {
        var word = button.querySelector('[data-motion-word]');
        if (word) {
          word.textContent = motion.paused ? 'Play' : 'Pause';
        }
        button.setAttribute('title', (motion.paused ? 'Play' : 'Pause') + ' animations');
      });
    }

    function update() {
      showMotionState();
      checkpoint();
      redraw();
    }

    toggles.forEach(function (button) {
      button.addEventListener('click', function () {
        motion.paused = !motion.paused;
        storeMotionPaused(motion.paused);
        describe();
        update();
      });
    });

    document.addEventListener('visibilitychange', function () {
      motion.hidden = document.visibilityState === 'hidden';
      update();
    });

    if (reducedMotion) {
      var onReduced = function (event) {
        motion.reduced = event.matches;
        update();
      };
      if (reducedMotion.addEventListener) {
        reducedMotion.addEventListener('change', onReduced);
      } else if (reducedMotion.addListener) {
        reducedMotion.addListener(onReduced);
      }
    }

    describe();
    update();
  }

  // A navigation link should take the visitor straight to the requested reference.
  function initReferences() {
    function reveal(hash) {
      var section = document.getElementById(hash.slice(1));
      if (section && section.classList.contains('ref-section')) {
        var details = section.querySelector('details.reference');
        if (details) {
          details.open = true;
        }
      }
    }
    document.addEventListener('click', function (event) {
      var link = event.target.closest && event.target.closest('a[href^="#"]');
      if (link && !event.defaultPrevented && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey) {
        reveal(link.hash);
      }
    });
    window.addEventListener('hashchange', function () { reveal(window.location.hash); });
    reveal(window.location.hash);
  }

  function init() {
    initReferences();
    initTheme();
    initMenu();
    initTabs();
    initCopy();
    initSectionSpy();
    initCodeScroll();
    initLive();
    initTools();
    initReveal();
    initMotion(initScrollCues());
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
