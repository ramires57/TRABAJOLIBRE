document.addEventListener("click", (event) => {
  const speakButton = event.target.closest("[data-speak]");
  const stopButton = event.target.closest("[data-speech-stop]");

  if (stopButton && "speechSynthesis" in window) {
    window.speechSynthesis.cancel();
  }

  if (speakButton) {
    if (!("speechSynthesis" in window)) {
      window.alert("Tu navegador no tiene disponible la lectura en voz alta.");
      return;
    }
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(speakButton.dataset.speak);
    utterance.lang = "es-PE";
    window.speechSynthesis.speak(utterance);
  }
});
