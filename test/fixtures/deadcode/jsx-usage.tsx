import React from 'react';
import { Panel } from './panel-lib';
import { PanelProps } from './panel-lib';

export function App(props: PanelProps): React.ReactElement {
  return (
    <Panel title={props.title}>
      <span>ok</span>
    </Panel>
  );
}
