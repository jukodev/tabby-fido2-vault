declare module 'tabby-core' {
  export const VaultService: import('@angular/core').InjectionToken<import('./storage').Vault>
  export const ConfigService: import('@angular/core').InjectionToken<import('./storage').Config>
  export const PlatformService: import('@angular/core').InjectionToken<
    import('./storage').Platform & { getAppVersion(): string }
  >
}
declare module 'tabby-settings' {
  export class SettingsTabProvider {}
}
