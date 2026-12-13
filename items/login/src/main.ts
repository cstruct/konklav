import { mount } from "svelte";

import App from "./App.svelte";
import "./app.css";
import { pickLanguage, useLanguage } from "./lib/i18n";

// The page's text in the person's language
// (`r[oidc.provider.login-page.languages]`), chosen before anything shows.
const language = pickLanguage(navigator.languages?.length ? navigator.languages : [navigator.language]);
useLanguage(language);
document.documentElement.lang = language;

mount(App, { target: document.getElementById("app")! });
