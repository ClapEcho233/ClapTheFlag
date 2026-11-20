import type { SandboxImageProfile } from "@claptheflag/core";

export const PACKAGE_NAME = "@claptheflag/sandbox" as const;

export interface SandboxDescriptor {
  id: string;
  imageProfile: SandboxImageProfile;
}
