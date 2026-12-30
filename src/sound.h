/* sound.h - the sounds of the popup, calculated here and played by the
 * desktop's own player. */
#ifndef ENC_SOUND_H
#define ENC_SOUND_H

/* Two rising bell notes if good, else two low buzzes, after delay_ms. Returns
 * at once. Without a player there is simply no sound. */
void sound_play(int good, int delay_ms);

#endif
