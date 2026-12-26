(function () {
  'use strict';

  function escapeHtml(text) {
    return text
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  function highlightJsTs(raw) {
    var pattern = /(\/\/[^\n]*|\/\*[\s\S]*?\*\/|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`|\b(?:import|export|from|const|let|var|new|async|await|return|if|else|for|of|in|try|catch|throw|type|interface|function|true|false|undefined|null|void|number|string|boolean|Buffer|Promise|Record)\b|\b(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?)\b)/g;
    var out = '';
    var last = 0;
    var match;
    while ((match = pattern.exec(raw)) !== null) {
      out += escapeHtml(raw.slice(last, match.index));
      var token = match[0];
      var cls = 'tok-kw';
      if (token.indexOf('//') === 0 || token.indexOf('/*') === 0) {
        cls = 'tok-com';
      } else if (token[0] === "'" || token[0] === '"' || token[0] === '`') {
        cls = 'tok-str';
      } else if (/^\d/.test(token)) {
        cls = 'tok-num';
      }
      out += '<span class="' + cls + '">' + escapeHtml(token) + '</span>';
      last = pattern.lastIndex;
    }
    out += escapeHtml(raw.slice(last));
    return out;
  }

  function highlightBash(raw) {
    var lines = raw.split('\n');
    return lines
      .map(function (line) {
        if (/^\s*#/.test(line)) {
          return '<span class="tok-com">' + escapeHtml(line) + '</span>';
        }
        var pattern = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\s--?[a-zA-Z0-9-]+|^--?[a-zA-Z0-9-]+|\b(?:npm|npx|node|stutter|sudo|systemctl|cp|cat)\b)/g;
        var out = '';
        var last = 0;
        var m;
        while ((m = pattern.exec(line)) !== null) {
          out += escapeHtml(line.slice(last, m.index));
          var tok = m[0];
          var cls = 'tok-kw';
          if (tok[0] === '"' || tok[0] === "'") {
            cls = 'tok-str';
          } else if (tok.trim().indexOf('-') === 0) {
            cls = 'tok-flag';
          }
          out += '<span class="' + cls + '">' + escapeHtml(tok) + '</span>';
          last = pattern.lastIndex;
        }
        out += escapeHtml(line.slice(last));
        return out;
      })
      .join('\n');
  }

  function highlightJson(raw) {
    var pattern = /("(?:\\.|[^"\\])*"|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?)/g;
    var out = '';
    var last = 0;
    var m;
    while ((m = pattern.exec(raw)) !== null) {
      out += escapeHtml(raw.slice(last, m.index));
      var tok = m[0];
      var cls = 'tok-num';
      if (tok[0] === '"') {
        var rest = raw.slice(pattern.lastIndex);
        cls = /^\s*:/.test(rest) ? 'tok-kw' : 'tok-str';
      } else if (tok === 'true' || tok === 'false' || tok === 'null') {
        cls = 'tok-kw';
      }
      out += '<span class="' + cls + '">' + escapeHtml(tok) + '</span>';
      last = pattern.lastIndex;
    }
    out += escapeHtml(raw.slice(last));
    return out;
  }

  function applyHighlighting() {
    var blocks = document.querySelectorAll('pre > code[data-lang]');
    blocks.forEach(function (el) {
      var lang = el.getAttribute('data-lang');
      var raw = el.textContent || '';
      if (lang === 'ts' || lang === 'js' || lang === 'typescript' || lang === 'javascript') {
        el.innerHTML = highlightJsTs(raw);
      } else if (lang === 'bash' || lang === 'sh') {
        el.innerHTML = highlightBash(raw);
      } else if (lang === 'json') {
        el.innerHTML = highlightJson(raw);
      }
    });
  }

  function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return fallbackCopy(text);
        }
      );
    }
    return Promise.resolve(fallbackCopy(text));
  }

  function fallbackCopy(text) {
    var ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (e) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  function flashCopied(btn, originalText) {
    btn.textContent = 'Copied';
    btn.classList.add('copied');
    setTimeout(function () {
      btn.textContent = originalText;
      btn.classList.remove('copied');
    }, 1500);
  }

  function initCopyButtons() {
    document.querySelectorAll('[data-copy-text]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var text = btn.getAttribute('data-copy-text') || '';
        var label = btn.textContent;
        copyText(text).then(function (ok) {
          if (ok) flashCopied(btn, label);
        });
      });
    });

    document.querySelectorAll('.code-block').forEach(function (block) {
      var btn = block.querySelector('.code-copy-btn');
      var code = block.querySelector('pre > code');
      if (!btn || !code) return;
      btn.addEventListener('click', function () {
        var label = btn.textContent;
        copyText(code.textContent || '').then(function (ok) {
          if (ok) flashCopied(btn, label);
        });
      });
    });

    var tabCopyBtn = document.getElementById('hero-copy-btn');
    if (tabCopyBtn) {
      tabCopyBtn.addEventListener('click', function () {
        var activePanel = document.querySelector('.code-tab-panel.active code');
        if (!activePanel) return;
        var label = tabCopyBtn.textContent;
        copyText(activePanel.textContent || '').then(function (ok) {
          if (ok) flashCopied(tabCopyBtn, label);
        });
      });
    }
  }

  function initTabs() {
    var tabs = document.querySelectorAll('.code-tab');
    var panels = document.querySelectorAll('.code-tab-panel');
    if (!tabs.length) return;

    tabs.forEach(function (tab) {
      tab.addEventListener('click', function () {
        var target = tab.getAttribute('aria-controls');
        tabs.forEach(function (t) {
          t.setAttribute('aria-selected', t === tab ? 'true' : 'false');
        });
        panels.forEach(function (p) {
          if (p.id === target) {
            p.classList.add('active');
          } else {
            p.classList.remove('active');
          }
        });
      });
    });
  }

  function initMobileSidebar() {
    var btn = document.getElementById('sidebar-toggle');
    var sidebar = document.getElementById('docs-sidebar');
    if (!btn || !sidebar) return;
    btn.addEventListener('click', function () {
      var open = sidebar.classList.toggle('open');
      btn.setAttribute('aria-expanded', open ? 'true' : 'false');
      btn.textContent = open ? 'Close menu' : 'Docs menu';
    });
  }

  applyHighlighting();
  initCopyButtons();
  initTabs();
  initMobileSidebar();
})();
