const animations = new WeakMap();
const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

function isOpening(details) {
  return animations.get(details)?.open ?? details.open;
}

function setOpen(details, open) {
  if (isOpening(details) === open) return;

  const previous = animations.get(details);
  const start = details.getBoundingClientRect();
  previous?.animation.cancel();
  animations.delete(details);
  delete details.dataset.disclosureMotion;

  const summary = details.querySelector(":scope > summary");
  if (!open && details.contains(document.activeElement) && !summary?.contains(document.activeElement)) {
    summary?.focus({ preventScroll: true });
  }
  if (reducedMotion.matches || !details.animate || !summary || !start.height) {
    details.open = open;
    return;
  }

  details.open = true;
  const style = getComputedStyle(details);
  const end = open ? details.getBoundingClientRect().height
    : summary.getBoundingClientRect().bottom - details.getBoundingClientRect().top
      + parseFloat(style.paddingBottom) + parseFloat(style.borderBottomWidth);
  if (Math.abs(end - start.height) < 1) {
    details.open = open;
    return;
  }

  details.dataset.disclosureMotion = open ? "opening" : "closing";
  const animation = details.animate(
    [{ height: `${start.height}px` }, { height: `${end}px` }],
    { duration: 200, easing: "cubic-bezier(.2, .75, .3, 1)", fill: "both" },
  );
  animations.set(details, { open, animation });
  animation.onfinish = () => {
    if (animations.get(details)?.animation !== animation) return;
    details.open = open;
    animation.cancel();
    animations.delete(details);
    delete details.dataset.disclosureMotion;
  };
}

export function animateDisclosures(root, guides) {
  for (const container of [root, guides]) {
    container.addEventListener("click", (event) => {
      if (event.defaultPrevented || reducedMotion.matches || !(event.target instanceof Element)) return;
      const summary = event.target.closest("summary");
      const details = summary?.parentElement;
      if (!(details instanceof HTMLDetailsElement) || details.firstElementChild !== summary || !details.animate) return;
      if (event.target.closest("a, button, input, select, textarea")) return;
      event.preventDefault();
      setOpen(details, !isOpening(details));
    });
  }

  // Keep the existing guide accordion behavior, including native keyboard toggles.
  guides.addEventListener("toggle", (event) => {
    const item = event.target;
    if (!item.open || !isOpening(item)) return;
    const peers = item.matches(".guide-app") ? guides.querySelectorAll(".guide-app[open]")
      : item.matches(".guide-stage") ? item.closest(".guide-app")?.querySelectorAll(".guide-stage[open]") : [];
    peers?.forEach(other => { if (other !== item) setOpen(other, false); });
  }, true);
}
