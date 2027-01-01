/** Fixed when the program is built; nothing on the server can change it. Without signers, a build never updates itself. */
import pkg from '../package.json'

type Build = { version: string; signers: string; url: string; modules: string; abuse: string }
declare const LAZYSEC_BUILD: Build
export const BUILD: Build = typeof LAZYSEC_BUILD === 'undefined' ? { version: pkg.version, signers: '', url: 'https://github.com/lazysec-com/lazysec/releases/latest/download', modules: 'https://github.com/lazysec-com/lazysec-modules/releases/latest/download', abuse: 'https://api.abuseipdb.com/api/v2' } : LAZYSEC_BUILD
export const VERSION = BUILD.version
