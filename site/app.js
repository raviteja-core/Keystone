(function () {
  var results = {
    alice: {
      verdict: "Allowed",
      meta: "depth: 2 · db_reads: 3",
      path: "user:alice -> owner -> document:smoke1 -> view"
    },
    bob: {
      verdict: "Denied",
      meta: "depth: 2 · db_reads: 4",
      path: "user:bob -> no owner or viewer tuple on document:smoke1"
    }
  };

  var checker = document.getElementById("checker");
  if (checker) {
    var buttons = checker.querySelectorAll(".subject-btn");
    var verdictEl = document.getElementById("result-verdict");
    var metaEl = document.getElementById("result-meta");
    var pathEl = document.getElementById("result-path");

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var subject = btn.getAttribute("data-subject");
        var data = results[subject];
        if (!data) {
          return;
        }

        checker.setAttribute("data-subject", subject);
        buttons.forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });

        verdictEl.textContent = data.verdict;
        metaEl.textContent = data.meta;
        pathEl.textContent = data.path;
      });
    });
  }

  var copyBtn = document.getElementById("copy-quickstart");
  var codeEl = document.getElementById("quickstart-code");
  if (copyBtn && codeEl) {
    var timer = null;

    function markCopied(ok) {
      if (timer) {
        clearTimeout(timer);
      }
      copyBtn.textContent = ok ? "Copied" : "Copy failed";
      copyBtn.setAttribute("data-copied", ok ? "true" : "false");
      timer = setTimeout(function () {
        copyBtn.textContent = "Copy";
        copyBtn.removeAttribute("data-copied");
      }, 2000);
    }

    copyBtn.addEventListener("click", function () {
      var text = codeEl.textContent.trim();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () {
            markCopied(true);
          },
          function () {
            fallbackCopy(text);
          }
        );
      } else {
        fallbackCopy(text);
      }
    });

    function fallbackCopy(text) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "absolute";
      area.style.left = "-9999px";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (e) {
        ok = false;
      }
      document.body.removeChild(area);
      markCopied(ok);
    }
  }
})();
