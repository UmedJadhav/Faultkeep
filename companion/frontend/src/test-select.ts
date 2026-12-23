import { fireEvent, within } from "@testing-library/react";

export function selectOption(trigger: HTMLElement, value: string) {
  if (trigger.getAttribute("aria-expanded") !== "true")
    fireEvent.click(trigger);
  const list = document.getElementById(trigger.getAttribute("aria-controls")!)!;
  const option = within(list)
    .getAllByRole("option")
    .find((item) => item.getAttribute("data-value") === value);
  if (!option) throw new Error(`Option ${value} is not available`);
  fireEvent.click(option);
}
