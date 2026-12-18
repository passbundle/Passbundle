// The test pages (pages/test/, site/README.md "Test pages"): forms for
// watching the PassBundle extension fill, save, and update logins. Nothing
// typed ever leaves the page: every form is handled here, and this script
// makes no requests. The CSP backs that up (form-action 'none', and
// default-src 'none' allows no fetch). What the markup asks for:
//
//   <form class="test-form" data-done="Signed in (nothing was sent)">: on
//     submit, the page shows that in #test-done, with Start over.
//   data-then="code-form" on a form: on submit, it's replaced by the form
//     with that id instead, as a site's next page would be.
//   <div class="test-stage"> in a form, with a <button data-next>: one step
//     of the form at a time. Enter in a step that isn't the last does Next.
//     Fields with data-required are required once their step shows.
//   <span data-echo="email">: the value typed in the field named email.
//   <input data-rules="rules-id"> and <ul id="rules-id"> with
//     <li data-rule="length:12-64|upper|lower|digit">: each rule is ticked as
//     it's met, and the form can't be sent until all are.
//   <input data-same-as="password">: has to match that field.
//   <div data-late="template-id" data-delay="1500">: the template's form
//     drawn after the delay, as a single-page app's sign-in is.
//   <p data-same-site hidden> beside <iframe>s: shown when this page is on
//     the same site as the frame from "another site", so it isn't one here.
//   <span data-host>: this page's host name (in a frame, the frame's).
//
// Buttons in the forms start disabled, so without this script no form can
// be sent at all.
(() => {
  const done = document.getElementById("test-done");
  const doneText = document.getElementById("test-done-text");

  const show = (el) => {
    el.hidden = false;
    for (const field of el.querySelectorAll("[data-required]")) field.required = true;
  };
  const firstField = (el) => el.querySelector("input:not([type=hidden]):not([readonly])");
  const stages = (form) => [...form.querySelectorAll(".test-stage")];
  const currentStage = (form) => stages(form).find((s) => !s.hidden);

  /** Ticks each rule the password meets; true when it meets them all. */
  function checkRules(input) {
    const list = document.getElementById(input.dataset.rules);
    if (!list) return true;
    const value = input.value;
    let all = true;
    for (const li of list.querySelectorAll("[data-rule]")) {
      const rule = li.dataset.rule;
      let met = false;
      if (rule.startsWith("length:")) {
        const [min, max] = rule.slice(7).split("-").map(Number);
        met = value.length >= min && value.length <= max;
      } else if (rule === "upper") met = /[A-Z]/.test(value);
      else if (rule === "lower") met = /[a-z]/.test(value);
      else if (rule === "digit") met = /[0-9]/.test(value);
      li.dataset.met = met ? "yes" : "no";
      const state = li.querySelector(".rule-state");
      if (state) state.textContent = met ? "Met: " : "Not yet: ";
      all &&= met;
    }
    input.setCustomValidity(all || value === "" ? "" : "This password doesn't meet the rules under it.");
    return all;
  }

  function checkSame(input) {
    const other = input.form?.elements.namedItem(input.dataset.sameAs);
    input.setCustomValidity(other && input.value !== "" && input.value !== other.value ? "The two passwords don't match." : "");
  }

  function checkAll(root) {
    for (const input of root.querySelectorAll("[data-rules]")) checkRules(input);
    for (const input of root.querySelectorAll("[data-same-as]")) checkSame(input);
  }

  function echo(form) {
    for (const span of document.querySelectorAll("[data-echo]")) {
      const field = form.elements.namedItem(span.dataset.echo);
      if (field && "value" in field) span.textContent = field.value;
    }
  }

  function next(form) {
    const all = stages(form);
    const at = all.indexOf(currentStage(form));
    for (const field of all[at].querySelectorAll("input")) {
      if (!field.reportValidity()) return;
    }
    echo(form);
    all[at].hidden = true;
    show(all[at + 1]);
    firstField(all[at + 1])?.focus();
  }

  function finish(form) {
    if (form.dataset.then) {
      const then = document.getElementById(form.dataset.then);
      echo(form);
      form.hidden = true;
      show(then);
      firstField(then)?.focus();
      return;
    }
    // The fields keep what was typed, as a page that's moving on does.
    form.hidden = true;
    doneText.textContent = form.dataset.done ?? "Done (nothing was sent)";
    done.hidden = false;
    done.focus();
  }

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) return;
    event.preventDefault();
    if (!form.classList.contains("test-form")) return;
    const stage = currentStage(form);
    if (stage && stage !== stages(form).at(-1)) {
      next(form);
      return;
    }
    checkAll(form);
    if (!form.reportValidity()) return;
    finish(form);
  });

  document.addEventListener("click", (event) => {
    const button = event.target instanceof Element ? event.target.closest("button") : null;
    if (!button) return;
    if (button.hasAttribute("data-next") && button.form) next(button.form);
    if (button.hasAttribute("data-restart")) restart();
  });

  document.addEventListener("input", (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement)) return;
    if (input.dataset.rules) checkRules(input);
    for (const same of input.form?.querySelectorAll("[data-same-as]") ?? []) checkSame(same);
  });

  // Drawn a moment after the page loads, from a template on the page: no
  // request, as a single-page app that has its code already.
  let late = [];
  function drawLate() {
    for (const holder of document.querySelectorAll("[data-late]")) {
      const template = document.getElementById(holder.dataset.late);
      setTimeout(() => {
        const nodes = [...template.content.cloneNode(true).childNodes];
        holder.after(...nodes);
        holder.hidden = true;
        late.push(...nodes);
        for (const node of nodes) if (node instanceof Element) wire(node);
      }, Number(holder.dataset.delay ?? 1500));
    }
  }

  function wire(root) {
    const forms = [...(root instanceof Element && root.matches(".test-form") ? [root] : []), ...root.querySelectorAll(".test-form")];
    for (const form of forms) {
      for (const button of form.querySelectorAll("button[disabled]")) button.disabled = false;
      for (const stage of stages(form)) {
        if (!stage.hidden) show(stage);
      }
    }
  }

  // Start over: the page as it loaded, with nothing typed.
  const initial = new Map([...document.querySelectorAll(".test-form, .test-stage")].map((el) => [el, el.hidden]));
  function restart() {
    for (const node of late) node.remove();
    late = [];
    for (const holder of document.querySelectorAll("[data-late]")) holder.hidden = false;
    for (const [el, hidden] of initial) el.hidden = hidden;
    for (const form of document.querySelectorAll(".test-form")) {
      form.reset();
      for (const field of form.querySelectorAll("[data-required]")) field.required = false;
    }
    for (const span of document.querySelectorAll("[data-echo]")) span.textContent = "";
    done.hidden = true;
    wire(document);
    checkAll(document);
    drawLate();
    const first = [...document.querySelectorAll(".test-form")].find((f) => !f.hidden);
    if (first) firstField(first)?.focus();
  }

  // The frame from "another site" is from this same site when this page is
  // on that site's own address (the preview's, say): say so.
  for (const note of document.querySelectorAll("[data-same-site]")) {
    const others = [...document.querySelectorAll("iframe[src^='https:']")].map((f) => new URL(f.src).hostname);
    const here = location.hostname;
    note.hidden = !others.some((other) => here === other || here.endsWith(`.${other}`));
  }
  for (const span of document.querySelectorAll("[data-host]")) span.textContent = location.hostname;

  wire(document);
  checkAll(document);
  drawLate();
})();
