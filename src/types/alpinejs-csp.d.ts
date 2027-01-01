// Le paquet @alpinejs/csp ne livre pas de types : seule la partie utilisée par src/web/client/ est décrite.
declare module '@alpinejs/csp' {
  interface AlpineInstance {
    /** Enregistre la fabrique d'un composant, désignée par `x-data="nom"`. */
    data(name: string, factory: () => object): void;
    start(): void;
  }
  const Alpine: AlpineInstance;
  export default Alpine;
}
