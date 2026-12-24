/**
 * Copy text to the clipboard in a way that works on plain HTTP.
 *
 * `navigator.clipboard` is only available in a secure context, so on
 * `http://<ip>:8080` it is undefined and calling it throws. The button must
 * still work there, so this falls back to a hidden textarea and the old
 * `document.execCommand("copy")`, which browsers still honour.
 *
 * Returns true when the text reached the clipboard.
 */
export async function copyText(text: string): Promise<boolean> {
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Permission refused or the page is not focused. Fall through to the
      // selection method, which may still work.
    }
  }
  return copyBySelection(text);
}

function copyBySelection(text: string): boolean {
  const field = document.createElement("textarea");
  field.value = text;
  // Keep it out of view and out of the tab order, and stop the page scrolling
  // to it on a phone.
  field.setAttribute("readonly", "");
  field.setAttribute("aria-hidden", "true");
  field.style.position = "fixed";
  field.style.top = "0";
  field.style.left = "0";
  field.style.width = "1px";
  field.style.height = "1px";
  field.style.padding = "0";
  field.style.border = "none";
  field.style.opacity = "0";
  document.body.appendChild(field);

  const previous = document.activeElement;
  let copied = false;
  try {
    field.focus({ preventScroll: true });
    field.select();
    field.setSelectionRange(0, text.length);
    copied = document.execCommand("copy");
  } catch {
    copied = false;
  } finally {
    document.body.removeChild(field);
    if (previous instanceof HTMLElement) {
      previous.focus({ preventScroll: true });
    }
  }
  return copied;
}
