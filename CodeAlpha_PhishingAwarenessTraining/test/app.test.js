'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {QUESTIONS,scoreAnswers,getResultMessage}=require('../app.js');
test('quiz has five questions with one valid answer each',()=>{assert.equal(QUESTIONS.length,5);for(const q of QUESTIONS){assert.ok(q.prompt);assert.equal(q.options.length,3);assert.ok(Number.isInteger(q.answer));assert.ok(q.answer>=0&&q.answer<q.options.length);assert.ok(q.explanation.length>20)}});
test('fictional question text contains no live links or credential collection',()=>{const text=JSON.stringify(QUESTIONS);assert.doesNotMatch(text,/https?:\/\//i);assert.doesNotMatch(text,/<a\b/i);assert.doesNotMatch(text,/enter your password/i);assert.doesNotMatch(text,/\.com\b/i)});
test('score is zero for no answers and counts only correct selected answers',()=>{assert.equal(scoreAnswers([]),0);assert.equal(scoreAnswers(QUESTIONS.map(q=>q.answer)),5);assert.equal(scoreAnswers(QUESTIONS.map((q,i)=>i===0?(q.answer+1)%q.options.length:q.answer)),4)});
test('result messages cover perfect, passing, and practice scores',()=>{assert.match(getResultMessage(5),/Excellent/);assert.match(getResultMessage(3),/solid start/i);assert.match(getResultMessage(0),/practice/i)});
test('content uses the reserved example domain',()=>{const text=require('node:fs').readFileSync(require('node:path').join(__dirname,'..','index.html'),'utf8');assert.match(text,/\.example/);assert.doesNotMatch(text,/<a\b[^>]*href=["']https?:/i)});
