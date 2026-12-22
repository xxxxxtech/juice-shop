describe('/api', () => {
  describe('challenge "restfulXssChallenge"', () => {
    beforeEach(() => {
      cy.login({ email: 'admin', password: 'admin123' })
    })

    it('sanitizes iframe descriptions when creating a product through the API', () => {
      cy.getCookie('token').then((token) => {
        cy.request({
          method: 'POST',
          url: '/api/Products',
          headers: {
            Authorization: `Bearer ${token?.value}`
          },
          body: {
            name: 'RestXSS',
            description: '<iframe src="javascript:alert(`xss`)">',
            price: 47.11
          }
        }).then((response) => {
          expect(response.status).to.equal(200)
          expect(response.body.data.description).not.to.include('<iframe')
        })
      })
    })
  })

  describe('challenge "changeProductChallenge"', () => {
    it('rejects unauthenticated product updates', () => {
      cy.request({
        method: 'PUT',
        url: '/api/Products/1',
        failOnStatusCode: false,
        body: {
          description: '<iframe src="javascript:alert(`xss`)">'
        }
      }).its('status').should('equal', 401)
    })
  })
})

describe('/rest/saveLoginIp', () => {
  describe('challenge "httpHeaderXssChallenge"', () => {
    beforeEach(() => {
      cy.login({
        email: 'admin',
        password: 'admin123'
      })
    })

    it('should be possible to save log-in IP when logged in', () => {
      cy.task('isDocker').then((isDocker) => {
        if (!isDocker) {
          cy.window().then(async () => {
            const response = await fetch(
              `${Cypress.config('baseUrl')}/rest/saveLoginIp`,
              {
                method: 'GET',
                cache: 'no-cache',
                headers: {
                  Authorization: `Bearer ${localStorage.getItem('token')}`,
                  'True-Client-IP': '<iframe src="javascript:alert(`xss`)">'
                }
              }
            )
            if (response.status === 200) {
              console.log('Success')
            }
          })
          cy.expectChallengeSolved({ challenge: 'HTTP-Header XSS' }) // TODO Add missing check for alert presence
        }
      })
    })
  })

  it('should not be possible to save log-in IP when not logged in', () => {
    cy.request({ url: '/rest/saveLoginIp', failOnStatusCode: false }).then(
      (response) => {
        console.log(response.body)
        expect(response.body).to.equal('Unauthorized')
      }
    )
  })
})
