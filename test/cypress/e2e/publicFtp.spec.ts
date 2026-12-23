function expectNotFound (url: string) {
  cy.request({ url, failOnStatusCode: false }).its('status').should('eq', 404)
}

describe('/ftp', () => {
  it('should not serve a directory listing', () => {
    expectNotFound('/ftp')
  })

  it('should not serve the confidential file /ftp/acquisitions.md', () => {
    expectNotFound('/ftp/acquisitions.md')
  })

  it('should not leak a stack trace when accessing /ftp/easter.egg', () => {
    cy.request({ url: '/ftp/easter.egg', failOnStatusCode: false }).then((response) => {
      expect(response.status).to.eq(404)
      expect(response.body).not.to.include('stacktrace')
    })
  })

  for (const file of ['coupons_2013.md.bak', 'package.json.bak', 'eastere.gg', 'suspicious_errors.yml', 'encrypt.pyc']) {
    it(`should not serve /ftp/${file} with poison null byte attack`, () => {
      expectNotFound(`/ftp/${file}%2500.md`)
    })
  }
})
