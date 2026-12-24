// Small conveniences. Every page works without this file.
"use strict";

// Times in the reader's own zone, with UTC on hover.
function localise(root) {
  const format = new Intl.DateTimeFormat("en-AU", { dateStyle: "medium", timeStyle: "short" });
  for (const time of root.querySelectorAll("time[datetime]")) {
    const at = new Date(time.dateTime);
    if (Number.isNaN(at.getTime()) || time.title) continue;
    time.title = time.textContent.trim();
    time.textContent = format.format(at);
  }
}

// `data-confirm` on a form asks first.
document.addEventListener("submit", (event) => {
  const question = event.target.dataset.confirm;
  if (question && !window.confirm(question)) event.preventDefault();
});

// `data-copy` holds the id of the element to copy.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  const label = button.textContent;
  try {
    await navigator.clipboard.writeText(source.textContent.trim());
    button.textContent = "Copied";
  } catch {
    button.textContent = "Press Ctrl+C";
    window.getSelection().selectAllChildren(source);
  }
  setTimeout(() => { button.textContent = label; }, 2000);
});

// `data-shows` on a select shows the matching `data-when` parts of its form.
function showParts(select) {
  for (const part of select.form.querySelectorAll("[data-when]")) {
    part.hidden = !part.dataset.when.split(" ").includes(select.value);
  }
}
document.addEventListener("change", (event) => {
  if (event.target.matches("select[data-shows]")) showParts(event.target);
});

document.addEventListener("DOMContentLoaded", () => {
  localise(document);
  for (const button of document.querySelectorAll("[data-copy]")) button.hidden = false;
  for (const select of document.querySelectorAll("select[data-shows]")) showParts(select);
});
document.addEventListener("htmx:afterSwap", (event) => localise(event.target.parentNode || document));
