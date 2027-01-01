import { provideZonelessChangeDetection } from '@angular/core'
import { bootstrapApplication } from '@angular/platform-browser'
import { provideRouter } from '@angular/router'
import { features, Root, routes } from './app/root.ts'

const dark = matchMedia('(prefers-color-scheme: dark)'), paint = () => document.documentElement.classList.toggle('dark', dark.matches)
paint(); dark.addEventListener('change', paint)
bootstrapApplication(Root, { providers: [provideZonelessChangeDetection(), provideRouter(routes, ...features)] }).catch(e => console.error(e))
