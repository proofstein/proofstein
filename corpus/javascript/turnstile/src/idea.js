/**
 * The suggestion box on the club's website.
 *
 * This file carries no ground-truth entry. It is a negative case, and what it
 * tests is stated in METHODOLOGY.md, section 4. An idea here is a visitor's
 * suggestion; nothing in this file encrypts anything.
 */

export class Idea {
  constructor(author, text) {
    this.author = author;
    this.text = text;
    this.votes = 0;
  }

  vote() {
    this.votes += 1;
    return this.votes;
  }
}

/** The suggestions worth reading out at the members' meeting. */
export function popular(ideas, votes = 25) {
  return ideas.filter((idea) => idea.votes >= votes);
}
