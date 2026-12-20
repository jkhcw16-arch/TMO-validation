// Resolve the repository's emitted .js specifiers to its original TypeScript sources.
import { registerHooks } from 'node:module';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
registerHooks({resolve(specifier, context, next) {
  if (context.parentURL?.startsWith('file:') && specifier.startsWith('.') && specifier.endsWith('.js')) {
    const target = new URL(specifier.slice(0,-3)+'.ts', context.parentURL);
    if (existsSync(fileURLToPath(target))) return next(target.href, context);
  }
  return next(specifier, context);
}});
