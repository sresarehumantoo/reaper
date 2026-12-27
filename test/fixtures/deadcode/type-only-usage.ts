import { Widget } from './widget-lib';
import { Formatter, Theme } from './format-lib';

class LocalBox {
  label = '';
}

interface Options {
  theme: Theme;
}

export const current: Formatter = makeFormatter();

export function render(opts: Options, box: LocalBox): Widget {
  return box.content;
}

function makeFormatter(): Formatter {
  return {} as Formatter;
}

export const items: Array<Widget> = [];
