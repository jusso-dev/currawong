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

// Dates are days where the reader is, as the times shown are. The moment such
// a day starts or ends goes along in the hidden field beside the date.
function moment(input) {
  const at = input.form && input.form.elements[`${input.name}_at`];
  if (!at) return;
  if (!input.value) { at.value = ""; return; }
  const [year, month, day] = input.value.split("-").map(Number);
  const time = input.name === "until"
    ? new Date(year, month - 1, day + 1).getTime() - 1000
    : new Date(year, month - 1, day).getTime();
  at.value = String(Math.floor(time / 1000));
}
// While the event goes down, so before htmx reads the form.
document.addEventListener("change", (event) => {
  if (event.target.matches("input[type=date]")) moment(event.target);
}, true);

function zones(root) {
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  const place = zone.split("/").pop().replaceAll("_", " ");
  for (const label of root.querySelectorAll("[data-zone]")) {
    if (place && place !== "UTC") label.textContent = `${place} time`;
  }
}

// `data-copy` holds the id of the element to copy.
document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  const source = document.getElementById(button.dataset.copy);
  if (!source) return;
  // The first part is what is seen; the rest names it for screen readers.
  const word = button.firstElementChild;
  try {
    await navigator.clipboard.writeText(source.textContent.trim());
    word.textContent = "Copied";
  } catch {
    word.textContent = "Press Ctrl+C";
    window.getSelection().selectAllChildren(source);
  }
  setTimeout(() => { word.textContent = "Copy"; }, 2000);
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
  zones(document);
  for (const input of document.querySelectorAll("input[type=date]")) if (input.value) moment(input);
  for (const button of document.querySelectorAll("[data-copy]")) button.hidden = false;
  for (const select of document.querySelectorAll("select[data-shows]")) showParts(select);
});
document.addEventListener("htmx:afterSwap", (event) => localise(event.target.parentNode || document));
