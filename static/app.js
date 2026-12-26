"use strict";
document.addEventListener("submit", function (e) {
  var message = e.target.getAttribute("data-confirm");
  if (message && !window.confirm(message)) e.preventDefault();
});
document.querySelectorAll("form[data-autosubmit] select").forEach(function (el) {
  el.addEventListener("change", function () { el.form.submit(); });
});
var follow = document.querySelector("a[data-autofollow]");
if (follow) window.location.assign(follow.href);
