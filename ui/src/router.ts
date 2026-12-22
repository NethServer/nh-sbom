//  Copyright (C) 2026 Nethesis S.r.l.
//  SPDX-License-Identifier: GPL-3.0-or-later

import { createRouter, createWebHashHistory } from 'vue-router'
import type { RouterHistory } from 'vue-router'
import DocumentsView from '@/views/DocumentsView.vue'
import ReportView from '@/views/ReportView.vue'
import SheetView from '@/views/SheetView.vue'
import VulnerabilitiesView from '@/views/VulnerabilitiesView.vue'

declare module 'vue-router' {
  interface RouteMeta {
    /** i18n key of the title, also used to mark the item of the menu */
    title?: string
  }
}

// GitHub Pages serves only files: the page is after the # of the address
export function createSiteRouter(history: RouterHistory = createWebHashHistory()) {
  return createRouter({
    history,
    routes: [
      {
        path: '/vulnerabilities',
        component: VulnerabilitiesView,
        meta: { title: 'vulnerabilities.title' },
      },
      { path: '/documents', component: DocumentsView, meta: { title: 'documents.title' } },
      {
        path: '/documents/:id',
        component: SheetView,
        props: true,
        meta: { title: 'documents.title' },
      },
      { path: '/report', component: ReportView, meta: { title: 'report.title' } },
      { path: '/:other(.*)*', redirect: '/vulnerabilities' },
    ],
    scrollBehavior: (to, from, saved) =>
      to.path === from.path ? undefined : (saved ?? { top: 0 }),
  })
}
