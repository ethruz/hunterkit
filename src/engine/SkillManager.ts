import fs from 'fs/promises';
import path from 'path';

export class SkillManager {
  private skillsDir: string;

  constructor(skillsDir: string = './src/skills') {
    this.skillsDir = path.resolve(skillsDir);
  }

  async loadSkill(category: string, name: string): Promise<string> {
    try {
      const filePath = path.join(this.skillsDir, category, `${name}.md`);
      return await fs.readFile(filePath, 'utf-8');
    } catch {
      return `[Skill Warning]: Could not find rule definition at ${category}/${name}.md`;
    }
  }
}
