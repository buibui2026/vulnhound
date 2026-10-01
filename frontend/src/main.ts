import { createApp } from 'vue'
import App from './App.vue'
import { createAppRouter } from './router'
import './style/tokens.css'
import './style/base.css'

createApp(App).use(createAppRouter()).mount('#app')
