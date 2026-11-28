/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// The one module that imports the Bootstrap 6 JavaScript bundle (third-party/bootstrap/bootstrap.bundle.min.js, ESM, Floating UI
// included). Pages and shared code import the plugins from here, never from the bundle path, so a version change touches one file.
// The bundle has no Accordion class (an accordion is native <details name> markup with no script) and no window.bootstrap global.
// Nothing is initialised here; a module that needs a plugin constructs it explicitly.
export {Collapse, Dialog, Drawer, Menu, Popover, Tab, Toast, Tooltip} from '../third-party/bootstrap/bootstrap.bundle.min.js';
