import test from 'node:test';
import assert from 'node:assert/strict';
import { PRESETS, buildPreset, runSolution, goalStatus } from '../src/labs.js';
import { exportLab, importLab, genRunning } from '../src/cli.js';

for (const p of PRESETS) {
  test(`preset "${p.title}": goals are open at the start and all met by the documented solution`, () => {
    const { lab, preset } = buildPreset(p.id);
    if (preset.goals.length) {
      assert.ok(goalStatus(lab, preset).some((g) => !g.done), 'not already solved');
      runSolution(lab, preset);
      assert.deepEqual(goalStatus(lab, preset).filter((g) => !g.done).map((g) => g.text), []);
    }
    const copy = importLab(JSON.parse(JSON.stringify(exportLab(lab))));
    for (const [id, d] of lab.devices) if (d.type === 'router' || d.type === 'switch') assert.equal(genRunning(copy.devices.get(id)), genRunning(d), 'save and load keeps configs');
  });
}
