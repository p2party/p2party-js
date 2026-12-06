export function preparePackageDeclarations(options: {
  packageRoot: string;
  sourceRoot: string;
}): { retained: string[]; removed: number; removedBytes: number };
export function validatePackageDeclarations(options: {
  packageRoot: string;
  packageName: string;
  dependencyRoots?: Record<string, string>;
  consumer: string;
  projectRoot: string;
  consumerRoot: string;
}): void;
