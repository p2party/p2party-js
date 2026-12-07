export const RESOLUTIONS: Record<
  string,
  { module: string; moduleResolution: string }
>;
export function writeModuleDeclarations(libRoot: string): void;
export function commonJsDeclarations(packageRoot: string): string[];
export function preparePackageDeclarations(options: { packageRoot: string }): {
  retained: string[];
  removed: number;
  removedBytes: number;
};
export function validatePackageDeclarations(options: {
  packageRoot: string;
  packageName: string;
  dependencyRoots?: Record<string, string>;
  consumer: string;
  projectRoot: string;
  consumerRoot: string;
}): void;
